//! The dialog to export virtual machines and checkpoints, and the wizard to import them.

use hvmanager_core::{
    CheckpointNode, DISKS_FOLDER, DiskPlan, ExportContent, ExportSpec, Fix, Follower, ImportKind, PlannedProblem,
    PlannedVm, VmDefinition, VmFolders, VmSettingsHost, VmSummary, host_join,
};
use rustolonia::Result;

use super::browse::PathKind;
use super::form::{Dialog, Form, Page, open_dialog};
use super::planned::{answers_problem, show_folders, show_problems};
use crate::backend::Lane;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

/// Something to export.
#[derive(Clone)]
struct Export {
    name: String,
    vm_id: String,
    content: ExportContent,
}

struct ExportDraft {
    exports: Vec<Export>,
    folder: String,
}

/// Open the dialog to export virtual machines, all to the same folder.
pub fn open_export_vms_dialog(state: &AppState, server_key: &str, vms: &[VmSummary]) -> Result<()> {
    let export = |vm: &VmSummary| Export {
        name: vm.name.clone(),
        vm_id: vm.id.clone(),
        content: ExportContent::Everything,
    };
    open_export_dialog(state, server_key, vms.iter().map(export).collect())
}

/// Open the dialog to export a checkpoint as a virtual machine.
pub fn open_export_checkpoint_dialog(
    state: &AppState,
    server_key: &str,
    vm: &VmSummary,
    checkpoint: &CheckpointNode,
) -> Result<()> {
    let export = Export {
        name: checkpoint.name.clone(),
        vm_id: vm.id.clone(),
        content: ExportContent::Checkpoint(checkpoint.id.clone()),
    };
    open_export_dialog(state, server_key, vec![export])
}

fn open_export_dialog(state: &AppState, server_key: &str, exports: Vec<Export>) -> Result<()> {
    let title = match exports.as_slice() {
        [only] => format!("Export {}", only.name),
        several => format!("Export {} Virtual Machines", several.len()),
    };
    let dialog = Dialog {
        title,
        size: (580.0, 270.0),
        accept: "Export",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Export", export_page).checked(|draft: &ExportDraft| {
            let is_missing = draft.folder.trim().is_empty();
            is_missing.then(|| "Enter the folder of the export.".to_owned())
        })],
        submit: export,
    };
    let folder = state.preferences.borrow().export_folder.clone();
    open_dialog(state, server_key, dialog, ExportDraft { exports, folder })?;
    Ok(())
}

fn export_page(form: &Form<ExportDraft>) -> Result<()> {
    let (folder, note) = {
        let draft = form.draft();
        let note = match draft.exports.as_slice() {
            [Export { name, content, .. }] => {
                let what = match content {
                    ExportContent::MachineOnly => "the virtual machine with its disks, without checkpoints",
                    ExportContent::Everything => "the virtual machine with its disks and checkpoints",
                    ExportContent::Checkpoint(_) => "the checkpoint, as a virtual machine without checkpoints",
                };
                format!("Copies {what} to a folder named {name}, made in this one.")
            }
            _ => "Copies each virtual machine with its disks and checkpoints to a folder with its name, made in this one."
                .to_owned(),
        };
        (draft.folder.clone(), note)
    };
    form.path("Folder:", &folder, PathKind::Folder, |draft, value| {
        draft.folder = value
    })?;
    form.note(&note)?;
    form.note("The export goes on after this dialog is closed. The list of virtual machines shows how far it is.")
}

fn export(form: &Form<ExportDraft>) {
    let (exports, folder) = {
        let draft = form.draft();
        (draft.exports.clone(), draft.folder.trim().to_owned())
    };
    form.state
        .change_preferences(|preferences| preferences.export_folder.clone_from(&folder));
    for Export { name, vm_id, content } in exports {
        let spec = ExportSpec {
            vm_id,
            folder: folder.clone(),
            content,
        };
        form.state.run_operation(
            &form.server_key,
            Lane::Dedicated,
            format!("Exporting {name}…"),
            format!("Exported {name}."),
            move |client| Box::pin(async move { client.export_vm(&spec, &Follower::default()).await }),
        );
    }
    form.close();
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

const PROBLEMS_PAGE: &str = "Problems";

#[derive(Default)]
struct ImportDraft {
    /// A folder, or a definition file.
    path: String,
    found: Vec<VmDefinition>,
    /// Path of the chosen one.
    definition: String,
    kind: ImportKind,
    /// What the host prepares, until it is imported.
    vm: Option<PlannedVm>,
    checkpoints_folder: String,
    removes_checkpoints: bool,
    has_own_folders: bool,
    folders: VmFolders,
    disks_from: String,
    disks_to: String,
    disks: DiskPlan,
    problems: Vec<PlannedProblem>,
    host: VmSettingsHost,
    /// Whether the user gave up the saved state.
    drops_state: bool,
}

impl ImportDraft {
    fn chosen(&self) -> Option<&VmDefinition> {
        self.found.iter().find(|found| found.path == self.definition)
    }

    fn copies(&self) -> bool {
        self.kind != ImportKind::InPlace
    }

    fn asks_checkpoints(&self) -> bool {
        self.vm.as_ref().is_some_and(|vm| !vm.missing_checkpoints.is_empty())
    }

    fn asks_disks(&self) -> bool {
        // A virtual machine that stays in place only needs them when they are not where it had them.
        let has_disks = self.vm.as_ref().is_some_and(|vm| vm.has_disks);
        has_disks && (self.copies() || !self.disks.missing.is_empty())
    }
}

/// Open the wizard to import a virtual machine.
pub fn open_import_vm_wizard(state: &AppState, server_key: &str) -> Result<()> {
    let dialog = Dialog {
        title: "Import Virtual Machine".to_owned(),
        size: (820.0, 600.0),
        accept: "Import",
        is_danger: false,
        finishes_early: false,
        pages: vec![
            Page::new("Folder", folder_page)
                .checked(|draft: &ImportDraft| {
                    let is_missing = draft.path.trim().is_empty();
                    is_missing.then(|| "Enter the folder of the virtual machine.".to_owned())
                })
                .then(find),
            Page::new("Virtual Machine", vm_page)
                .checked(|draft| draft.chosen().is_none().then(|| "Choose a virtual machine.".to_owned())),
            Page::new("Import Type", kind_page).then(plan),
            Page::new("Checkpoints", checkpoints_page)
                .shown_if(ImportDraft::asks_checkpoints)
                .checked(|draft| {
                    let is_missing = !draft.removes_checkpoints && draft.checkpoints_folder.trim().is_empty();
                    is_missing.then(|| "Enter the folder of the checkpoints, or remove them.".to_owned())
                })
                .then(solve_checkpoints),
            Page::new("Folders", folders_page)
                .shown_if(|draft| draft.vm.is_some() && draft.copies())
                .checked(|draft| draft.folders.problem())
                .then(set_folders),
            Page::new("Virtual Hard Disks", disks_page)
                .shown_if(ImportDraft::asks_disks)
                .checked(|draft| {
                    if draft.disks_from.trim().is_empty() {
                        Some("Enter the folder of the virtual hard disks.".to_owned())
                    } else if draft.copies() && draft.disks_to.trim().is_empty() {
                        Some("Enter the folder that the virtual hard disks are copied to.".to_owned())
                    } else {
                        None
                    }
                })
                .then(|form| check(form, false)),
            Page::new(PROBLEMS_PAGE, problems_page)
                .shown_if(|draft| !draft.problems.is_empty())
                .checked(|draft| answers_problem(&draft.problems, &draft.host))
                .then(solve_problems),
            Page::new("Summary", summary_page),
        ],
        submit: import,
    };
    let form = open_dialog(state, server_key, dialog, ImportDraft::default())?;
    form.when_closed(|form| {
        let Some(vm) = form.draft_mut().vm.take() else { return };
        form.state.run(
            &form.server_key,
            Lane::Shared,
            "Cleaning up…",
            move |client| Box::pin(async move { client.discard_planned_vm(&vm.id).await }),
            |state, result| {
                if let Err(err) = result {
                    state.report_error(format!("The import left a planned virtual machine: {err}"));
                }
            },
        );
    })
}

fn folder_page(form: &Form<ImportDraft>) -> Result<()> {
    form.note("The folder of an exported virtual machine, on the server. A definition file is accepted too.")?;
    let path = form.draft().path.clone();
    form.path("Folder:", &path, PathKind::Folder, |draft, value| draft.path = value)
}

fn find(form: &Form<ImportDraft>) {
    let path = form.draft().path.trim().to_owned();
    form.prepare(
        "Looking for virtual machines…",
        move |client| Box::pin(async move { client.find_vm_definitions(&path).await }),
        |form, found| {
            if found.is_empty() {
                form.show_error("There is no virtual machine in this folder.");
                return;
            }
            {
                let mut draft = form.draft_mut();
                draft.found = found;
                if draft.chosen().is_none() {
                    let first = draft.found.first().map(|found| found.path.clone());
                    draft.definition = first.unwrap_or_default();
                }
            }
            form.go_on();
        },
    );
}

fn vm_page(form: &Form<ImportDraft>) -> Result<()> {
    let (found, definition) = {
        let draft = form.draft();
        (draft.found.clone(), draft.definition.clone())
    };
    let choices: Vec<(String, &str)> = found
        .iter()
        .map(|found| (found.path.clone(), found.name.as_str()))
        .collect();
    form.choices(&choices, &definition, |draft, value| draft.definition = value)?;
    if let Some(chosen) = found.iter().find(|found| found.path == definition) {
        form.heading(&chosen.name)?;
        form.fact("Created", &chosen.created)?;
        form.fact("File", &chosen.path)?;
    }
    Ok(())
}

fn kind_page(form: &Form<ImportDraft>) -> Result<()> {
    let current = form.draft().kind;
    for kind in ImportKind::ALL {
        form.choices(&[(kind, kind.label())], &current, |draft, value| draft.kind = value)?;
        form.note(kind.note())?;
    }
    Ok(())
}

/// Have the host prepare the virtual machine, which tells what has to be asked.
fn plan(form: &Form<ImportDraft>) {
    let (old, definition, kind) = {
        let mut draft = form.draft_mut();
        draft.problems.clear();
        draft.disks = DiskPlan::default();
        draft.drops_state = false;
        (draft.vm.take(), draft.definition.clone(), draft.kind)
    };
    form.prepare(
        "Reading the virtual machine…",
        move |client| {
            Box::pin(async move {
                if let Some(old) = old {
                    client.discard_planned_vm(&old.id).await?;
                }
                let disks_to = client.host_settings().await?.default_vhd_path;
                Ok((client.plan_import(&definition, kind).await?, disks_to))
            })
        },
        |form, (vm, disks_to)| {
            {
                let mut draft = form.draft_mut();
                draft.disks_from = host_join(VmDefinition::export_folder(&draft.definition), DISKS_FOLDER);
                draft.disks_to = disks_to;
                draft.folders = vm.folders.clone();
                draft.has_own_folders = false;
                draft.vm = Some(vm);
            }
            go_on_or_check(form, |draft| draft.asks_checkpoints() || draft.copies());
        },
    );
}

/// Go to the next question, or check the virtual machine when there is none.
fn go_on_or_check(form: &Form<ImportDraft>, has_question: fn(&ImportDraft) -> bool) {
    let has_question = has_question(&form.draft());
    if has_question {
        form.go_on();
    } else {
        check(form, false);
    }
}

fn checkpoints_page(form: &Form<ImportDraft>) -> Result<()> {
    let (missing, folder, removes) = {
        let draft = form.draft();
        let missing = draft.vm.as_ref().map(|vm| vm.missing_checkpoints.clone());
        (
            missing.unwrap_or_default(),
            draft.checkpoints_folder.clone(),
            draft.removes_checkpoints,
        )
    };
    form.note("The files of these checkpoints were not found:")?;
    for name in &missing {
        form.paragraph(&format!("• {name}"))?;
    }
    form.choices(
        &[(false, "Look for them in a folder"), (true, "Remove them")],
        &removes,
        |draft, value| draft.removes_checkpoints = value,
    )?;
    if removes {
        return form.warning("What the checkpoints hold is lost. The disks that only they use stay in the folder.");
    }
    form.path("Folder:", &folder, PathKind::Folder, |draft, value| {
        draft.checkpoints_folder = value;
    })
}

fn solve_checkpoints(form: &Form<ImportDraft>) {
    let (id, folder, removes) = {
        let draft = form.draft();
        let Some(vm) = &draft.vm else { return };
        (
            vm.id.clone(),
            draft.checkpoints_folder.trim().to_owned(),
            draft.removes_checkpoints,
        )
    };
    form.prepare(
        if removes {
            "Removing the checkpoints…"
        } else {
            "Reading the checkpoints…"
        },
        move |client| {
            Box::pin(async move {
                if removes {
                    client.remove_missing_checkpoints(&id).await?;
                } else {
                    client.import_checkpoints(&id, &folder).await?;
                }
                client.planned_vm(&id).await
            })
        },
        |form, vm| {
            let is_solved = vm.missing_checkpoints.is_empty();
            form.draft_mut().vm = Some(vm);
            if is_solved {
                go_on_or_check(form, ImportDraft::copies);
            } else {
                form.redraw();
                form.show_error("Some checkpoints are not in this folder.");
            }
        },
    );
}

fn folders_page(form: &Form<ImportDraft>) -> Result<()> {
    let (has_own, folders) = {
        let draft = form.draft();
        (draft.has_own_folders, draft.folders.clone())
    };
    form.note("Where the server keeps the virtual machine. Its virtual hard disks are on another page.")?;
    form.toggle("Keep it in other folders", has_own, |draft, value| {
        draft.has_own_folders = value;
        if let (false, Some(vm)) = (value, &draft.vm) {
            draft.folders = vm.folders.clone();
        }
    })?;
    form.set_editable(has_own);
    show_folders(form, &folders, |draft, edit| edit(&mut draft.folders))
}

fn set_folders(form: &Form<ImportDraft>) {
    let (id, folders) = {
        let draft = form.draft();
        let Some(vm) = &draft.vm else { return };
        (vm.id.clone(), draft.folders.clone())
    };
    form.prepare(
        "Setting the folders…",
        move |client| Box::pin(async move { client.set_planned_folders(&id, &folders).await }),
        |form, ()| go_on_or_check(form, ImportDraft::asks_disks),
    );
}

fn disks_page(form: &Form<ImportDraft>) -> Result<()> {
    let (from, to, copies, missing) = {
        let draft = form.draft();
        (
            draft.disks_from.clone(),
            draft.disks_to.clone(),
            draft.copies(),
            draft.disks.missing.clone(),
        )
    };
    if !missing.is_empty() {
        form.warning("These virtual hard disks were not found. Without them, choose what to do on the next page.")?;
        for name in &missing {
            form.paragraph(&format!("• {name}"))?;
        }
    }
    form.path("Folder that has them:", &from, PathKind::Folder, |draft, value| {
        draft.disks_from = value;
    })?;
    if copies {
        form.path("Copy them to:", &to, PathKind::Folder, |draft, value| {
            draft.disks_to = value;
        })?;
    }
    Ok(())
}

/// Find the disks and have the host check the virtual machine. `is_answered` once the problems were solved, when the
/// disks can be anywhere.
fn check(form: &Form<ImportDraft>, is_answered: bool) {
    let (id, from, to) = {
        let draft = form.draft();
        let Some(vm) = &draft.vm else { return };
        let to = draft.copies().then(|| draft.disks_to.trim().to_owned());
        (vm.id.clone(), draft.disks_from.trim().to_owned(), to)
    };
    // The first time, a virtual machine that stays in place has its disks where it says.
    let falls_back = is_answered || to.is_none();
    form.prepare(
        "Checking the virtual machine…",
        move |client| {
            Box::pin(async move {
                let plan = client.plan_disks(&id, &from, to.as_deref(), falls_back).await?;
                client.link_disks(&plan, false).await?;
                Ok((plan, client.check_planned_vm(&id).await?))
            })
        },
        move |form, (disks, (problems, host))| {
            let was_asking = form.draft().asks_disks();
            let conflict = disks.conflict().map(|copy| copy.source.clone());
            let is_solved = problems.is_empty();
            {
                let mut draft = form.draft_mut();
                draft.disks = disks;
                draft.problems = problems;
                draft.host = host;
            }
            if let Some(source) = conflict {
                form.show_error(format!("Another disk would be copied to the same file as {source}."));
            } else if is_answered && !is_solved {
                form.redraw();
                form.show_error("Some problems are left.");
            } else if !was_asking && form.draft().asks_disks() {
                // They were not expected to be missing.
                form.go_to("Virtual Hard Disks");
            } else {
                form.go_on();
            }
        },
    );
}

fn problems_page(form: &Form<ImportDraft>) -> Result<()> {
    let (problems, host) = {
        let draft = form.draft();
        (draft.problems.clone(), draft.host.clone())
    };
    show_problems(form, &problems, &host, |draft| &mut draft.problems)
}

fn solve_problems(form: &Form<ImportDraft>) {
    let (id, problems) = {
        let mut draft = form.draft_mut();
        let drops_state = draft
            .problems
            .iter()
            .any(|problem| matches!(problem.fix, Fix::DiscardSavedState { is_accepted: true }));
        draft.drops_state |= drops_state;
        let Some(vm) = &draft.vm else { return };
        (vm.id.clone(), draft.problems.clone())
    };
    form.prepare(
        "Solving the problems…",
        move |client| Box::pin(async move { client.fix_planned_vm(&id, &problems).await }),
        |form, ()| check(form, true),
    );
}

fn summary_page(form: &Form<ImportDraft>) -> Result<()> {
    let draft = form.draft();
    let Some(vm) = &draft.vm else { return Ok(()) };
    form.fact("Virtual machine", &vm.name)?;
    form.fact("Import", draft.kind.label())?;
    form.fact("Definition", &draft.definition)?;
    let folders = if draft.copies() { &draft.folders } else { &vm.folders };
    form.fact("Configuration", &folders.configuration)?;
    form.fact("Checkpoints", &folders.checkpoints)?;
    form.fact("Smart paging file", &folders.smart_paging)?;
    if draft.disks.copies.is_empty() {
        let files: Vec<&str> = draft.disks.links.iter().map(|link| link.source.as_str()).collect();
        return form.fact("Virtual hard disks", &files.join("\n"));
    }
    form.heading("Files to copy")?;
    for copy in &draft.disks.copies {
        form.paragraph(&format!("{}\n→ {}", copy.source, copy.destination))?;
    }
    Ok(())
}

fn import(form: &Form<ImportDraft>) {
    let (vm, disks, old_files) = {
        let draft = form.draft();
        let Some(vm) = draft.vm.clone() else { return };
        // The files of a state that was given up, when they are not in the folder of an export.
        let old_files = (draft.drops_state && !draft.copies()).then(|| vm.folders.configuration.clone());
        (vm, draft.disks.clone(), old_files)
    };
    form.submit_followed(
        format!("Importing {}…", vm.name),
        move |client, follower| {
            Box::pin(async move {
                client.realize_import(&vm.id, &disks, &follower).await?;
                if let Some(folder) = old_files {
                    client.delete_saved_state_files(&vm.id, &folder).await;
                }
                Ok(vm)
            })
        },
        |form, result| match result {
            Ok(vm) => {
                form.draft_mut().vm = None;
                form.state.status_text.set(format!("Imported {}.", vm.name));
                form.close();
            }
            Err(hvmanager_core::HvError::Cancelled) => {}
            Err(err) => show_new_problems(form, err.to_string()),
        },
    );
}

/// What was right when it was checked can have changed since: ask about it again, if it can be solved.
fn show_new_problems(form: &Form<ImportDraft>, error: String) {
    let Some(id) = form.draft().vm.as_ref().map(|vm| vm.id.clone()) else {
        return;
    };
    form.prepare(
        "Checking the virtual machine…",
        move |client| Box::pin(async move { client.check_planned_vm(&id).await }),
        move |form, (problems, host)| {
            let is_solved = problems.is_empty();
            {
                let mut draft = form.draft_mut();
                draft.problems = problems;
                draft.host = host;
            }
            if !is_solved {
                form.go_to(PROBLEMS_PAGE);
            }
            form.show_error(error);
        },
    );
}
