#![allow(clippy::unwrap_used, reason = "tests")]

use std::time::{Duration, SystemTime};

use ironmsrpc_icpr::CertTransBlob;
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, RpcSid};

use crate::{
    Attribute, CaPermissions, CaRights, Cell, Column, Extension, FileTime, OfficerRights, QueryError, RestrictedAce,
    ResultRow, RowPage, Schema, SeekOperator, SortOrder, Value, ValueType, ViewQuery, read_column_ids,
};

fn blob(words: &[u32]) -> CertTransBlob {
    words
        .iter()
        .copied()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>()
        .into()
}

fn columns() -> Vec<Column> {
    let types = [
        ("Number", ValueType::Integer),
        ("When", ValueType::Date),
        ("Bytes", ValueType::Binary),
        ("Text", ValueType::Text),
    ];
    let columns = types.iter().zip(7..).map(|((name, value_type), index)| Column {
        index,
        value_type: *value_type,
        indexed: index == 7,
        max_length: 64,
        name: (*name).to_owned(),
        display_name: format!("{name} é"),
    });
    columns.collect()
}

fn page() -> RowPage {
    let values = [
        Value::Integer(5),
        Value::Date(FileTime(132_223_104_000_000_000)),
        Value::Binary(vec![1, 2, 3]),
        Value::from("héllo"),
    ];
    let cells = values.into_iter().zip(7..).map(|(value, column)| Cell {
        column,
        value_type: value.value_type(),
        value: Some(value),
    });
    let mut cells: Vec<_> = cells.collect();
    let first = ResultRow {
        id: 3,
        cells: cells.clone(),
    };
    for cell in &mut cells {
        cell.value = None;
    }
    RowPage {
        rows: vec![first, ResultRow { id: 9, cells }],
        total: Some(2),
    }
}

#[test]
fn tables() {
    let table = Column::write_all(&columns()).into();
    assert_eq!(Column::read_all(4, &table).unwrap(), columns());
    let page = page();
    assert_eq!(RowPage::read(2, &page.write().into()).unwrap(), page);
    let attributes = vec![Attribute {
        name: "a".to_owned(),
        value: String::new(),
    }];
    let table = Attribute::write_all(&attributes).into();
    assert_eq!(Attribute::read_all(1, &table).unwrap(), attributes);
    let extensions = vec![Extension {
        oid: "2.5.29.15".to_owned(),
        critical: true,
        disabled: false,
        origin: 3,
        value: vec![3, 2, 5, 0xA0],
    }];
    let table = Extension::write_all(&extensions).into();
    assert_eq!(Extension::read_all(1, &table).unwrap(), extensions);
    assert_eq!(read_column_ids(2, &blob(&[4, 0x5001])).unwrap(), [4, 0x5001]);
    assert_eq!(RowPage::read(0, &CertTransBlob(None)).unwrap(), RowPage::default());
}

/// Every table cut anywhere, and with every number in it replaced, is refused or read, and never grows.
#[test]
fn hostile_tables() {
    let extension = Extension {
        oid: "1.2".to_owned(),
        critical: false,
        disabled: true,
        origin: 0,
        value: vec![1; 9],
    };
    let attribute = Attribute {
        name: "name".to_owned(),
        value: "value".to_owned(),
    };
    let tables = [
        Column::write_all(&columns()),
        page().write(),
        Attribute::write_all(&[attribute.clone(), attribute]),
        Extension::write_all(&[extension.clone(), extension]),
    ];
    let read = |count, table: Vec<u8>| {
        let limit = table.len() * 4;
        let table = table.into();
        if let Ok(columns) = Column::read_all(count, &table) {
            assert!(columns.iter().map(|column| column.name.len()).sum::<usize>() <= limit * 2);
        }
        if let Ok(page) = RowPage::read(count, &table) {
            let cells = page.rows.iter().flat_map(|row| &row.cells);
            let values = cells.filter_map(|cell| cell.value.as_ref());
            assert!(values.map(|value| value.to_bytes().len()).sum::<usize>() <= limit * 2);
        }
        let _ = Attribute::read_all(count, &table);
        let _ = Extension::read_all(count, &table);
        let _ = read_column_ids(count, &table);
    };
    for table in tables {
        for length in 0..table.len() {
            read(2, table[..length].to_vec());
        }
        for at in 0..table.len() / 4 {
            for value in [0, 1, 11, 13, 0x7FFF_FFFF, 0xFFFF_FFF0, u32::MAX] {
                let mut table = table.clone();
                table[at * 4..at * 4 + 4].copy_from_slice(&value.to_le_bytes());
                read(2, table);
            }
        }
        read(u32::MAX, table);
    }
}

#[test]
fn refused_tables() {
    // More entries than bytes.
    assert!(Column::read_all(2, &blob(&[0; 5])).is_err());
    assert!(read_column_ids(u32::MAX, &blob(&[0])).is_err());
    // A row of no length, which could be read for ever.
    assert!(RowPage::read(u32::MAX, &blob(&[1, 0, 0, 0, 0, 0])).is_err());
    // More columns than the row is long.
    assert!(RowPage::read(1, &blob(&[1, 0x1000_0000, 12])).is_err());
    // A value after the row, though in the table.
    assert!(RowPage::read(1, &blob(&[1, 1, 28, 1, 0, 28, 4, 5])).is_err());
    // A number of three bytes.
    assert!(RowPage::read(1, &blob(&[1, 1, 32, 1, 0, 28, 3, 5])).is_err());
    // A text without its end.
    assert!(Attribute::read_all(1, &blob(&[8, 8, 0x0041_0041])).is_err());
    // A hundred names that are the same long text.
    let mut words = vec![800; 200];
    words.extend([0x0041_0041; 100]);
    words.push(0);
    assert!(Attribute::read_all(100, &blob(&words)).is_err());
}

#[test]
fn queries() {
    let schema = Schema { columns: columns() };
    let query = schema.query(["text", "Number"]).unwrap();
    assert_eq!(query.columns, [10, 7]);
    let query = schema.restrict(query, "Number", SeekOperator::Greater, 4).unwrap();
    let query = schema
        .restrict_sorted(query, "Text", SeekOperator::LessOrEqual, "m", SortOrder::Descending)
        .unwrap();
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        query.write(&mut e).unwrap();
        let stub = e.into_inner();
        assert_eq!(ViewQuery::read(&mut NdrDecoder::new(syntax, &stub)).unwrap(), query);
        for length in 0..stub.len() {
            assert!(ViewQuery::read(&mut NdrDecoder::new(syntax, &stub[..length])).is_err());
        }
    }
    let twice = schema.restrict_sorted(query.clone(), "Number", SeekOperator::Less, 9, SortOrder::Ascending);
    assert_eq!(twice, Err(QueryError::SortedTwice));
    let wrong = schema.restrict(query.clone(), "Number", SeekOperator::Equal, "4");
    assert_eq!(wrong, Err(QueryError::WrongType("Number".to_owned())));
    let binary = schema.restrict(query, "Bytes", SeekOperator::Less, Value::Binary(vec![1]));
    assert!(binary.is_err());
    assert_eq!(schema.query(["No"]), Err(QueryError::UnknownColumn("No".to_owned())));
}

#[test]
fn times() {
    let start = FileTime(132_223_104_000_000_000);
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800);
    assert_eq!(start.to_system_time(), Some(time));
    assert_eq!(FileTime::from_system_time(time), start);
    let before = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
    assert_eq!(FileTime::from_system_time(before).to_system_time(), Some(before));
    let _ = FileTime(u64::MAX).to_system_time();
    let _ = FileTime(0).to_system_time();
}

fn sid(rid: u32) -> RpcSid {
    RpcSid::new(5, vec![21, rid])
}

fn sid_bytes(rid: u32) -> Vec<u8> {
    let mut bytes = vec![1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
    bytes.extend(rid.to_le_bytes());
    bytes
}

fn descriptor(aces: &[(u8, u32, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (kind, mask, rest) in aces {
        body.extend([*kind, 0]);
        body.extend(u16::try_from(rest.len() + 8).unwrap().to_le_bytes());
        body.extend(mask.to_le_bytes());
        body.extend(rest);
    }
    let mut bytes = vec![1, 0, 4, 0x80];
    bytes.resize(16, 0);
    bytes.extend(20_u32.to_le_bytes());
    bytes.extend([2, 0]);
    bytes.extend(u16::try_from(body.len() + 8).unwrap().to_le_bytes());
    bytes.extend(u16::try_from(aces.len()).unwrap().to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(body);
    bytes
}

#[test]
fn permissions() {
    let bytes = descriptor(&[(1, 2, sid_bytes(7)), (0, 0x103, sid_bytes(7)), (0, 0x200, sid_bytes(8))]);
    let permissions = CaPermissions::from_security_descriptor(&bytes).unwrap();
    assert_eq!(
        permissions.rights_of(&[sid(7)]),
        Some(CaRights::ADMINISTRATOR | CaRights::READ)
    );
    assert_eq!(permissions.rights_of(&[sid(8)]), Some(CaRights::ENROLL));
    assert_eq!(permissions.rights_of(&[sid(9)]), Some(CaRights::default()));
    for length in 0..bytes.len() {
        assert_eq!(CaPermissions::from_security_descriptor(&bytes[..length]), None);
    }
}

/// What an entry of these kinds denies, and to whom, is not known here.
#[test]
fn uncertain_permissions() {
    for (kind, is_uncertain) in [
        (5, false),
        (6, true),
        (9, false),
        (10, true),
        (11, false),
        (12, true),
        (2, false),
    ] {
        let mut bytes = descriptor(&[(kind, 1, sid_bytes(7)), (0, 1, sid_bytes(7))]);
        let permissions = CaPermissions::from_security_descriptor(&bytes).unwrap();
        assert_eq!(permissions.is_uncertain, is_uncertain, "{kind}");
        assert_eq!(permissions.entries.as_ref().unwrap().len(), 1);
        let rights = (!is_uncertain).then_some(CaRights::ADMINISTRATOR);
        assert_eq!(permissions.rights_of(&[sid(7)]), rights, "{kind}");

        // It is only for what is below, and there is nothing below a CA.
        bytes[29] = 8;
        let permissions = CaPermissions::from_security_descriptor(&bytes).unwrap();
        assert_eq!(permissions.rights_of(&[sid(7)]), Some(CaRights::ADMINISTRATOR));
    }
}

#[test]
fn rights_of_officers() {
    let mut rest = sid_bytes(7);
    rest.extend([1, 0, 0, 0]);
    rest.extend(sid_bytes(8));
    rest.extend([b'U', 0, 0, 0]);
    let bytes = descriptor(&[(9, 0x1_0000, rest)]);
    let entries = vec![RestrictedAce {
        sid: sid(7),
        allowed: true,
        subjects: vec![sid(8)],
        template: Some("U".to_owned()),
    }];
    let old = OfficerRights::read(true, &bytes).unwrap();
    assert_eq!((old.officers, old.enrollment_agents), (Some(entries.clone()), None));
    assert_eq!(OfficerRights::read(false, &[]), Some(OfficerRights::default()));
    assert_eq!(OfficerRights::read(false, &[0; 4]), Some(OfficerRights::default()));

    let mut both = bytes.clone();
    both.extend([1, 0, 0, 0]);
    both.extend(&bytes);
    let read = OfficerRights::read(true, &both).unwrap();
    assert_eq!(read.officers.as_ref(), Some(&entries));
    assert_eq!(read.enrollment_agents, Some(entries));
    for length in (0..both.len()).filter(|length| *length != bytes.len()) {
        assert_eq!(OfficerRights::read(true, &both[..length]), None, "{length}");
    }
    // As many accounts as there are numbers.
    let mut rest = sid_bytes(7);
    rest.extend([0xFF; 4]);
    assert_eq!(OfficerRights::read(true, &descriptor(&[(9, 0x1_0000, rest)])), None);
}
