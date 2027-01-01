//! Opt-in test of exports and imports, on disposable virtual machines of the local host (`HVMANAGER_LIVE_CRUD=1`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use hvmanager_core::{
    DiskPlan, ExportContent, ExportSpec, Fix, Follower, HvError, HyperVClient, ImportKind, ItemMove, MoveFiles,
    MoveItemKind, MoveOutcome, MoveSpec, NewVmDisk, NewVmSpec, PlannedVm, ServerConnectionConfig, VirtualSwitch,
    VirtualSwitchType, VmFolders,
};

const NAME: &str = "hvmanager-live-import";
const SWITCH: &str = "hvmanager-live-import-switch";

struct Lab {
    client: HyperVClient,
    folder: PathBuf,
}

impl Lab {
    fn path(&self, name: &str) -> String {
        self.folder.join(name).to_string_lossy().into_owned()
    }

    /// Delete what an earlier run or this one made.
    async fn clean(&mut self) {
        for (id, _) in self.machines().await {
            self.client.vm_delete(&id).await.expect("vm_delete");
        }
        self.remove_switch().await;
        let _ = std::fs::remove_dir_all(&self.folder);
    }

    async fn remove_switch(&mut self) {
        let switches = self.client.list_switches().await.expect("list_switches");
        if let Some(switch) = switches.into_iter().find(|switch| switch.name == SWITCH) {
            self.client.delete_switch(&switch.path).await.expect("delete_switch");
        }
    }

    /// The virtual machines of this test, with the files of their disks.
    async fn machines(&mut self) -> Vec<(String, Vec<String>)> {
        let mut found = Vec::new();
        for vm in self.client.list_vms().await.expect("list_vms") {
            if vm.name == NAME {
                let disks = self.client.list_vm_hard_disk_paths(&vm.id).await.expect("disks");
                found.push((vm.id, disks));
            }
        }
        found
    }

    async fn plan(&mut self, definition: &str, kind: ImportKind) -> PlannedVm {
        self.client.plan_import(definition, kind).await.expect("plan_import")
    }

    async fn disks(&mut self, id: &str, source: &str, destination: Option<&str>) -> DiskPlan {
        let plan = self.client.plan_disks(id, source, destination, destination.is_some());
        plan.await.expect("plan_disks")
    }

    /// Move all the files to one folder, then the disk alone, and the paging file alone.
    async fn move_files(&mut self, id: &str) {
        let source = self.client.move_source(id).await.expect("move_source");
        let kinds: Vec<MoveItemKind> = source.items.iter().map(|item| item.kind).collect();
        let (disk, folders) = (
            MoveItemKind::Disk,
            [
                MoveItemKind::Configuration,
                MoveItemKind::Checkpoints,
                MoveItemKind::SmartPaging,
            ],
        );
        assert_eq!(kinds[0], disk);
        assert_eq!(kinds[1..], folders, "{source:#?}");
        assert_eq!(source.items[0].name, "disk.vhdx");
        assert!(
            source.items[0].size_bytes > 0 && source.items[1].size_bytes > 0,
            "{source:#?}"
        );
        let steps: Vec<String> = Vec::new();
        let steps = Arc::new(Mutex::new(steps));
        let heard = Arc::clone(&steps);
        let follower = Follower::new(move |text| heard.lock().expect("lock").push(text));

        let together = self.path("together");
        let spec = MoveSpec {
            source,
            files: MoveFiles::OneFolder(together.clone()),
            ..Default::default()
        };
        let moved = self.client.move_vm(&spec, &[], &follower).await;
        assert_eq!(moved.expect("move_vm"), MoveOutcome::Moved);
        assert!(!steps.lock().expect("lock").is_empty());
        let source = self.client.move_source(id).await.expect("move_source");
        assert!(
            source.items.iter().all(|item| item.path.starts_with(&together)),
            "{source:#?}"
        );

        let apart = self.path("apart");
        let to_apart = |index: usize| ItemMove {
            item: source.items[index].clone(),
            folder: apart.clone(),
            pool: String::new(),
        };
        let spec = MoveSpec {
            files: MoveFiles::Items(vec![to_apart(0), to_apart(3)]),
            source: source.clone(),
            ..Default::default()
        };
        let moved = self.client.move_vm(&spec, &[], &follower).await;
        assert_eq!(moved.expect("move_vm"), MoveOutcome::Moved);
        let source = self.client.move_source(id).await.expect("move_source");
        let is_apart: Vec<bool> = source.items.iter().map(|item| item.folder() == apart).collect();
        assert_eq!(is_apart, [true, false, false, true], "{source:#?}");
        let (settings, _) = self.client.vm_settings(id, None).await.expect("vm_settings");
        assert!(settings.has_checkpoints);
    }

    /// Leave the adapters without network. Nothing else may be wrong.
    async fn disconnect(&mut self, id: &str, count: usize) {
        let (problems, host) = self.client.check_planned_vm(id).await.expect("check_planned_vm");
        let is_network = |fix: &Fix| matches!(fix, Fix::Network { .. });
        assert!(problems.iter().all(|problem| is_network(&problem.fix)), "{problems:#?}");
        assert!(problems.iter().all(|problem| problem.problem(&host).is_none()));
        assert_eq!(problems.len(), count, "{problems:#?}");
        let fixed = self.client.fix_planned_vm(id, &problems).await;
        fixed.expect("fix_planned_vm");
        let (problems, _) = self.client.check_planned_vm(id).await.expect("check_planned_vm");
        assert!(problems.is_empty(), "{problems:#?}");
    }
}

#[tokio::test]
async fn machines_are_exported_and_imported() {
    if std::env::var("HVMANAGER_LIVE_CRUD").ok().as_deref() != Some("1") {
        return;
    }
    let mut client = HyperVClient::connect(ServerConnectionConfig::local())
        .await
        .expect("connect to local Hyper-V host");
    let folder = client.host_settings().await.expect("host_settings").default_vhd_path;
    let folder = PathBuf::from(folder).join(NAME);
    let mut lab = Lab { client, folder };
    lab.clean().await;
    std::fs::create_dir(&lab.folder).expect("create the test folder");
    let follower = Follower::new(|text| println!("{text}"));

    // A machine with a checkpoint, on a switch that will not be there any more.
    let (old, _) = lab.client.switch_settings().await.expect("switch_settings");
    let mut wanted = old.clone();
    wanted.switches.push(VirtualSwitch {
        id: "new".to_owned(),
        name: SWITCH.to_owned(),
        switch_type: VirtualSwitchType::Private,
        ..Default::default()
    });
    let saved = lab.client.save_switch_settings(&old, &mut wanted).await;
    saved.expect("create the switch");
    let switches = lab.client.list_switches().await.expect("list_switches");
    let switch = switches.into_iter().find(|switch| switch.name == SWITCH);
    let spec = NewVmSpec {
        name: NAME.to_owned(),
        store_path: Some(lab.path("machines")),
        generation: 2,
        startup_memory_mb: 512,
        switch_id: switch.map(|switch| switch.id),
        disk: NewVmDisk::New {
            path: lab.path("disk.vhdx"),
            size_gb: 1,
        },
        ..Default::default()
    };
    let id = lab.client.create_vm(&spec).await.expect("create_vm");
    let checkpoint = lab.client.create_checkpoint(&id, Some("before")).await;
    let checkpoint = checkpoint.expect("create_checkpoint").0.id;

    lab.move_files(&id).await;

    let export = |folder: String, content| ExportSpec {
        vm_id: id.clone(),
        folder,
        content,
    };
    let (all, one) = (lab.path("all"), lab.path("one"));
    let everything = export(all.clone(), ExportContent::Everything);
    lab.client.export_vm(&everything, &follower).await.expect("export");
    let alone = export(one.clone(), ExportContent::Checkpoint(checkpoint));
    lab.client.export_vm(&alone, &follower).await.expect("export");
    lab.remove_switch().await;

    // The export of a checkpoint is a machine with the name of the checkpoint, and none itself.
    let one = ExportSpec::result_folder(&one, NAME);
    let found = lab.client.find_vm_definitions(&one).await.expect("definitions");
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].name, "before");
    let planned = lab.plan(&found[0].path, ImportKind::Copy).await;
    assert_ne!(planned.id, id);
    assert!(planned.missing_checkpoints.is_empty(), "{planned:#?}");
    assert!(planned.has_disks, "{planned:#?}");
    let dropped = lab.client.discard_planned_vm(&planned.id).await;
    dropped.expect("discard_planned_vm");
    let gone = lab.client.planned_vm(&planned.id).await;
    gone.expect_err("the planned machine is gone");

    // A copy with a new identifier, next to the original.
    let all = ExportSpec::result_folder(&all, NAME);
    let found = lab.client.find_vm_definitions(&all).await.expect("definitions");
    assert_eq!(found.len(), 1, "{found:#?}");
    let definition = found[0].path.clone();
    let planned = lab.plan(&definition, ImportKind::Copy).await;
    let disks = format!("{all}\\Virtual Hard Disks");
    let copies = lab.path("copies");
    let plan = lab.disks(&planned.id, &disks, Some(&copies)).await;
    assert!(plan.missing.is_empty(), "{plan:#?}");
    assert_eq!((plan.links.len(), plan.copies.len()), (2, 2), "{plan:#?}");
    assert_eq!(plan.copies[1].parent.as_ref(), Some(&plan.copies[0].destination));
    lab.client.link_disks(&plan, false).await.expect("link_disks");
    lab.disconnect(&planned.id, 2).await;

    let cancelled = Follower::default();
    cancelled.cancel();
    let stopped = lab.client.realize_import(&planned.id, &plan, &cancelled).await;
    assert!(matches!(stopped, Err(HvError::Cancelled)), "{stopped:?}");
    let leftovers = std::fs::read_dir(&copies).map_or(0, Iterator::count);
    assert_eq!(leftovers, 0);

    let realized = lab.client.realize_import(&planned.id, &plan, &follower).await;
    realized.expect("realize_import");
    let machines = lab.machines().await;
    assert_eq!(machines.len(), 2);
    let copy = machines.iter().find(|(other, _)| *other == planned.id);
    let copy = copy.expect("the copy").1.clone();
    assert!(copy.iter().all(|disk| disk.starts_with(&copies)), "{copy:#?}");
    let info = lab.client.inspect_vhd(&copy[0]).await.expect("inspect_vhd");
    assert_eq!(info.chain_problem, None);
    assert!(info.parent_path.starts_with(&copies), "{info:#?}");
    let existing = lab.client.realize_import(&id, &plan, &follower).await;
    assert!(matches!(existing, Err(HvError::InvalidInput(_))), "{existing:?}");

    // In place, once its checkpoint is found again.
    for (id, _) in &machines {
        lab.client.vm_delete(id).await.expect("vm_delete");
    }
    let moved = lab.path("Snapshots");
    std::fs::rename(format!("{all}\\Snapshots"), &moved).expect("move the checkpoints");
    let planned = lab.plan(&definition, ImportKind::InPlace).await;
    assert_eq!(planned.id, id);
    assert_eq!(planned.missing_checkpoints.len(), 1, "{planned:#?}");
    assert!(planned.folders.configuration.eq_ignore_ascii_case(&all), "{planned:#?}");
    let imported = lab.client.import_checkpoints(&id, &moved).await;
    imported.expect("import_checkpoints");
    let planned = lab.client.planned_vm(&id).await.expect("planned_vm");
    assert!(planned.missing_checkpoints.is_empty(), "{planned:#?}");

    // Again, without the checkpoint this time.
    let planned = lab.plan(&definition, ImportKind::InPlace).await;
    assert_eq!(planned.missing_checkpoints.len(), 1, "{planned:#?}");
    let removed = lab.client.remove_missing_checkpoints(&id).await;
    removed.expect("remove_missing_checkpoints");
    let plan = lab.disks(&id, &disks, None).await;
    assert_eq!((plan.links.len(), plan.copies.len()), (1, 0), "{plan:#?}");
    lab.client.link_disks(&plan, false).await.expect("link_disks");
    lab.disconnect(&id, 1).await;
    let realized = lab.client.realize_import(&id, &plan, &follower).await;
    realized.expect("realize_import");
    let machines = lab.machines().await;
    assert_eq!(machines.len(), 1);
    assert!(machines[0].1[0].starts_with(&disks), "{machines:#?}");

    // Restored without its disk.
    let bare = lab.path("bare");
    let everything = export(bare.clone(), ExportContent::Everything);
    lab.client.export_vm(&everything, &follower).await.expect("export");
    lab.client.vm_delete(&id).await.expect("vm_delete");
    let bare = ExportSpec::result_folder(&bare, NAME);
    for folder in [format!("{bare}\\Virtual Hard Disks"), disks] {
        std::fs::remove_dir_all(folder).expect("delete the disks");
    }
    let found = lab.client.find_vm_definitions(&bare).await.expect("definitions");
    let planned = lab.plan(&found[0].path, ImportKind::Restore).await;
    assert_eq!(planned.id, id);
    let folders = VmFolders::in_one(&lab.path("restored"));
    let set = lab.client.set_planned_folders(&id, &folders).await;
    set.expect("set_planned_folders");
    let plan = lab.disks(&id, &lab.path("nowhere"), None).await;
    assert_eq!(plan.missing.len(), 1, "{plan:#?}");
    let (mut problems, _) = lab.client.check_planned_vm(&id).await.expect("check_planned_vm");
    println!("{problems:#?}");
    for problem in &mut problems {
        if let Fix::Disk { removes, .. } = &mut problem.fix {
            *removes = true;
        }
    }
    let fixed = lab.client.fix_planned_vm(&id, &problems).await;
    fixed.expect("fix_planned_vm");
    lab.disconnect(&id, 0).await;
    let realized = lab.client.realize_import(&id, &DiskPlan::default(), &follower).await;
    realized.expect("realize_import");
    assert_eq!(lab.machines().await, [(id, Vec::new())]);
    lab.clean().await;
    assert!(!lab.folder.exists());
}
