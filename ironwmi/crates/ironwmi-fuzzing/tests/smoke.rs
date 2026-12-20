//! Runs the fuzzing oracles on the stable toolchain: seeds (specification vectors, generated messages), then
//! mutations of them. Set `IRONWMI_FUZZ_ITERATIONS` to run longer and `IRONWMI_FUZZ_SEED` to explore other
//! mutations.

#![expect(clippy::unwrap_used, clippy::print_stderr, reason = "tests")]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use ironwmi_pdu::{ContextValue, Uuid, WbemContext};
use ironwmi_wmio::{Decode as _, EncodingUnit, ObjectBlock, ReadCursor, encode_vec};
use ironwmi_wsman::encryption::{self, Protocol};
use ironwmi_wsman::{Instance, Settings, Value, request, wmi_resource_uri};

const DEFAULT_ITERATIONS: usize = 2_000;

/// A small deterministic generator (xorshift64*), so failures reproduce.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// Bytes that commonly break lengths, offsets and markup.
const INTERESTING: [u8; 12] = [0x00, 0x01, 0x7f, 0x80, 0xff, 0x12, 0x34, 0x56, 0x78, b'<', b'>', b'"'];

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], data: &mut Vec<u8>) {
    for _ in 0..=rng.below(4) {
        match rng.below(8) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = rng.byte();
            }
            2 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = INTERESTING[rng.below(INTERESTING.len())];
            }
            3 if !data.is_empty() => {
                let start = rng.below(data.len());
                let len = rng.below(data.len() - start + 1);
                data.drain(start..start + len);
            }
            4 if data.len() >= 4 => {
                // A 32-bit length or offset set to an extreme.
                let i = rng.below(data.len() - 3);
                let value: u32 = [0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0xFFFF][rng.below(6)];
                data[i..i + 4].copy_from_slice(&value.to_le_bytes());
            }
            5 => {
                let i = rng.below(data.len() + 1);
                let insert: Vec<u8> = (0..rng.below(16)).map(|_| rng.byte()).collect();
                data.splice(i..i, insert);
            }
            6 if !seeds.is_empty() && !data.is_empty() => {
                // Splice a piece of another seed.
                let other = &seeds[rng.below(seeds.len())];
                if !other.is_empty() {
                    let start = rng.below(other.len());
                    let end = start + rng.below(other.len() - start + 1);
                    let at = rng.below(data.len());
                    data.splice(at..at, other[start..end].iter().copied());
                }
            }
            _ => {
                if !data.is_empty() {
                    let len = rng.below(data.len() + 1);
                    data.truncate(len);
                }
            }
        }
    }
}

fn run(name: &str, oracle: fn(&[u8]), seeds: &[Vec<u8>]) {
    let iterations = std::env::var("IRONWMI_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_ITERATIONS);
    let seed = std::env::var("IRONWMI_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x1A0_5EED_u64);
    let mut rng = Rng(seed
        ^ name
            .bytes()
            .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
        | 1);
    let check = |data: &[u8]| {
        if catch_unwind(AssertUnwindSafe(|| oracle(data))).is_err() {
            eprintln!("{name}: failing input ({} bytes): {data:02x?}", data.len());
            panic!("{name} failed");
        }
    };
    for seed in seeds {
        check(seed);
    }
    for _ in 0..iterations {
        let mut data = seeds.get(rng.below(seeds.len())).cloned().unwrap_or_default();
        mutate(&mut rng, seeds, &mut data);
        check(&data);
    }
}

/// The objects of the [MS-WMIO] 3 examples, encoded as encoding units.
fn objects() -> Vec<Vec<u8>> {
    let vectors: [&[u8]; 4] = [
        include_bytes!("../../ironwmi-wmio/tests/vectors/base.bin"),
        include_bytes!("../../ironwmi-wmio/tests/vectors/myclass.bin"),
        include_bytes!("../../ironwmi-wmio/tests/vectors/instance.bin"),
        include_bytes!("../../ironwmi-wmio/tests/vectors/methods.bin"),
    ];
    let mut seeds: Vec<Vec<u8>> = vectors.iter().map(|v| v.to_vec()).collect();
    for vector in vectors {
        if let Ok(object) = ObjectBlock::decode(&mut ReadCursor::new(&vector[8..]))
            && let Ok(bytes) = encode_vec(&EncodingUnit::new(object))
        {
            seeds.push(bytes);
        }
    }
    seeds
}

fn requests() -> Vec<Vec<u8>> {
    let settings = Settings::new("http://localhost:5985/wsman");
    let uri = wmi_resource_uri("root\\cimv2", "Win32_Process");
    let embedded = Instance::new(
        "Win32_ProcessStartup",
        wmi_resource_uri("root\\cimv2", "Win32_ProcessStartup"),
    )
    .with("PriorityClass", Value::Text("64".into()));
    [
        request::enumerate_wql("root\\cimv2", "SELECT Name FROM Win32_Process WHERE Handle = '4'", 10),
        request::enumerate(&uri, 1),
        request::get(&uri, &[("Handle", "4")]),
        request::delete(&uri, &[("Handle", "4")]),
        request::put(
            &uri,
            &[("Handle", "4")],
            ironwmi_wsman::instance_xml("Win32_Process", &uri, &[("Name", Value::Text("x".into()))]),
        ),
        request::create(
            &uri,
            ironwmi_wsman::instance_xml("Win32_Process", &uri, &[("Handle", Value::Text("9".into()))]),
        ),
        request::invoke(
            &uri,
            &[],
            "Create",
            &[("ProcessStartupInformation", Value::Instance(embedded))],
        ),
        request::pull(
            &wmi_resource_uri("root\\cimv2", "*"),
            "uuid:00000000-0000-0000-0000-000000000001",
            5,
        ),
        request::subscribe_wql(
            "root\\cimv2",
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance.Name = 'x'",
        ),
        request::get_class("root\\cimv2", "Win32_Process"),
        request::enumerate_associated(
            "root\\cimv2",
            &ironwmi_wsman::Reference::new("root\\cimv2", "Win32_Process", &[("Handle", "4")]),
            ironwmi_wsman::AssociationKind::Associators,
            &ironwmi_wsman::AssociationFilter {
                association_class: Some("Win32_SessionProcess".into()),
                role: Some("Dependent".into()),
                result_class: Some("Win32_LogonSession".into()),
                result_role: Some("Antecedent".into()),
            },
            10,
        ),
    ]
    .iter()
    .map(|r| r.envelope(&settings, "uuid:1").into_bytes())
    .chain([request::identify_envelope().into_bytes()])
    .collect()
}

/// Responses of the test server to the generated requests, and a class definition.
fn responses() -> Vec<Vec<u8>> {
    let mut repository = ironwmi_server::Repository::new();
    repository.add(
        "root\\cimv2",
        Instance::new("Win32_Process", "")
            .with("Name", Value::Text("cmd.exe".into()))
            .with("Handle", Value::Text("4".into()))
            .with(
                "CreationDate",
                Value::DateTime("2026-12-20T08:45:29.557429-05:00".into()),
            )
            .with("Codes", Value::Array(vec![Value::Text("1".into()), Value::Null])),
    );
    let mut responder = ironwmi_server::Responder::new(Arc::new(Mutex::new(repository)));
    let mut seeds: Vec<Vec<u8>> = requests()
        .iter()
        .map(|r| responder.respond(core::str::from_utf8(r).unwrap()).into_bytes())
        .collect();
    seeds.push(
        br#"<s:Envelope xmlns:s="s"><s:Body><CLASS NAME="Win32_Process"><PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY><PROPERTY NAME="CreationDate" TYPE="datetime"/><PROPERTY.ARRAY NAME="Codes" TYPE="uint16"/><METHOD NAME="Create" TYPE="uint32"><PARAMETER NAME="ProcessId" TYPE="uint32"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER></METHOD></CLASS></s:Body></s:Envelope>"#
            .to_vec(),
    );
    seeds
}

#[test]
fn encoding_unit() {
    run("encoding_unit", ironwmi_fuzzing::encoding_unit, &objects());
}

#[test]
fn object_array() {
    // The header of an ObjectArray (byte ordering, signature), then objects.
    let mut seeds = vec![b"\0\0\0\0WBEMDATA".to_vec()];
    for object in objects() {
        let mut array = b"\0\0\0\0WBEMDATA".to_vec();
        array.extend_from_slice(&(u32::try_from(object.len()).unwrap()).to_le_bytes());
        array.extend_from_slice(&object);
        seeds.push(array);
    }
    run("object_array", ironwmi_fuzzing::object_array, &seeds);
}

#[test]
fn dcom_response() {
    let mut seeds = Vec::new();
    for selector in 0..12u8 {
        // An ORPCTHAT (flags, no extensions), then a pointer and a status, and an object.
        let mut stub = vec![selector, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x02, 0x00];
        stub.extend_from_slice(&objects()[4 % objects().len()]);
        seeds.push(stub);
        seeds.push(vec![selector; 24]);
    }
    run("dcom_response", ironwmi_fuzzing::dcom_response, &seeds);
}

#[test]
fn context() {
    let context = WbemContext::new(Uuid::from_le_bytes([7; 16]))
        .with("__ProviderArchitecture", ContextValue::I4(64))
        .with("Name", ContextValue::Bstr("value".into()))
        .with("Flag", ContextValue::Bool(true))
        .with("Real", ContextValue::R8(1.5));
    run("context", ironwmi_fuzzing::context, &[context.encode().unwrap()]);
}

#[test]
fn wsman_response() {
    run("wsman_response", ironwmi_fuzzing::wsman_response, &responses());
}

#[test]
fn encrypted() {
    let one = encryption::encode(Protocol::Spnego, 5, &[1; 16], b"hello");
    let mut two = encryption::encode(Protocol::CredSsp, 3, &[2; 16], b"abc");
    two.extend_from_slice(&encryption::encode(Protocol::Kerberos, 1, &[3; 16], b"z"));
    run("encrypted", ironwmi_fuzzing::encrypted, &[one, two]);
}

#[test]
fn server_request() {
    run("server_request", ironwmi_fuzzing::server_request, &requests());
}

/// Inputs that broke an oracle once.
#[test]
fn regressions() {
    let bytes = |hex: &str| -> Vec<u8> { hex.split(',').map(|h| u8::from_str_radix(h, 16).unwrap()).collect() };
    // An instance of a class whose properties Data1 and Data2 share a value table slot (refused since).
    ironwmi_fuzzing::encoding_unit(&bytes(OVERLAPPING_SLOTS));
    // An IWbemContext with an array of 0xFFFFFFFF VT_NULL elements, which take no octets (refused since).
    let mut context = WbemContext::new(Uuid::from_le_bytes([0; 16]))
        .with("Numbers", ContextValue::Array(vec![ContextValue::Ui4(1)]))
        .encode()
        .unwrap();
    let len_at = 4 + 16 + 4 + 4 + 14 + 4 + 2;
    context[len_at - 2..len_at].copy_from_slice(&0x2001u16.to_le_bytes());
    context[len_at..len_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    ironwmi_fuzzing::context(&context);
}

const OVERLAPPING_SLOTS: &str = "78,56,34,12,d3,01,00,00,06,00,44,50,52,41,56,41,54,2d,44,45,56,00,00,52,4f,4f,54,00,76,01,00,00,00,00,00,00,00,11,00,00,00,0e,00,00,00,00,42,61,73,65,00,06,00,00,00,11,00,00,00,09,00,00,00,00,08,00,00,00,16,00,00,00,04,00,00,00,27,00,00,00,2e,00,00,00,55,00,00,00,5c,00,00,00,99,00,00,00,a0,00,00,00,c7,00,00,00,cb,00,00,00,47,ff,ff,ff,ff,ff,ff,ff,ff,fd,00,00,00,ff,ff,ff,ff,11,01,00,80,00,4d,79,43,6c,61,73,73,00,00,44,65,73,63,72,69,70,74,69,6f,6e,00,00,4d,79,43,6c,61,73,73,20,45,78,61,6d,70,6c,65,00,00,41,72,72,61,79,00,13,20,00,00,03,00,0c,00,00,00,01,00,00,00,11,00,00,00,0a,00,00,80,03,08,00,00,00,4d,00,00,00,00,75,69,6e,74,33,32,00,00,44,61,74,61,31,00,08,00,00,00,01,00,04,00,00,00,01,00,00,00,27,00,00,00,0a,00,00,80,03,08,00,00,00,91,00,00,00,03,00,00,80,00,0b,00,00,00,ff,ff,04,00,00,80,00,0b,00,00,00,ff,ff,00,73,74,72,69,6e,67,00,00,44,61,74,61,32,00,08,00,00,00,02,00,01,00,00,00,01,00,00,00,11,00,00,00,0a,00,00,80,03,08,00,00,00,bf,00,00,00,00,73,74,72,69,6e,67,00,00,49,64,00,03,40,00,00,00,00,00,00,00,00,00,00,00,00,1c,00,00,00,0a,00,00,80,23,08,00,00,00,f5,00,00,00,01,00,00,80,33,0b,00,00,00,ff,ff,00,73,69,6e,74,33,32,00,00,64,65,66,61,75,6c,74,56,61,6c,75,65,00,00,00,00,00,00,00,49,00,00,00,00,00,00,00,00,20,7b,00,00,00,19,00,00,00,00,00,00,00,09,00,00,00,04,00,00,00,01,26,00,00,80,00,4d,79,43,6c,61,73,73,00,03,00,00,00,01,00,00,00,02,00,00,00,03,00,00,00,00,53,74,72,69,6e,67,46,69,65,6c,64,00";
