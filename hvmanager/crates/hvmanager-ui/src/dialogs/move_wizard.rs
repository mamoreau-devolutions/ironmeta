//! Move Wizard: a virtual machine to another host, or its files to other folders.

use hvmanager_core::format::format_bytes;
use hvmanager_core::{
    HostDrive, ItemMove, MoveDestination, MoveFiles, MoveItemKind, MoveOutcome, MoveSource, MoveSpec, PlannedProblem,
    VmFolders, VmSettingsHost,
};
use rustolonia::Result;

use super::browse::PathKind;
use super::form::{Dialog, Form, Page, open_dialog};
use super::planned::{answers_problem, show_folders, show_problems};
use super::vm_settings::pool_list;
use crate::backend::Lane;
use crate::state::AppState;

const FOLDERS_PAGE: &str = "Folders";
const PROBLEMS_PAGE: &str = "Problems";

/// Where the files go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Place {
    /// Where the other host puts them.
    Host,
    #[default]
    OneFolder,
    /// A folder for each disk; the rest stays, or goes where the other host puts it.
    Disks,
    /// A folder for each part.
    Parts,
    /// They do not move.
    Stay,
}

impl Place {
    const TO_HOST: [(Self, &str, &str); 5] = [
        (
            Self::OneFolder,
            "One folder",
            "All the files go to a folder of the other server.",
        ),
        (
            Self::Host,
            "The folders of the other server",
            "The other server puts the files in the folders of its Hyper-V settings.",
        ),
        (
            Self::Disks,
            "A folder for each virtual hard disk",
            "The other files go to the folders of the other server.",
        ),
        (
            Self::Parts,
            "A folder for each part",
            "Virtual hard disks, configuration, checkpoints and smart paging file each have their own folder.",
        ),
        (
            Self::Stay,
            "Leave the files where they are",
            "Only the virtual machine moves. Its files are on shared storage that the other server reaches too.",
        ),
    ];
    const ON_HOST: [(Self, &str, &str); 3] = [
        (Self::OneFolder, "One folder", "All the files go to one folder."),
        (
            Self::Disks,
            "A folder for each virtual hard disk",
            "The other files stay where they are.",
        ),
        (
            Self::Parts,
            "A folder for each part",
            "Virtual hard disks, configuration, checkpoints and smart paging file each have their own folder.",
        ),
    ];

    const fn choices(to_host: bool) -> &'static [(Self, &'static str, &'static str)] {
        if to_host { &Self::TO_HOST } else { &Self::ON_HOST }
    }

    const fn asks_parts(self) -> bool {
        matches!(self, Self::Disks | Self::Parts)
    }
}

struct MoveDraft {
    vm_id: String,
    vm_name: String,
    /// Once it is read.
    source: Option<MoveSource>,
    drives: Vec<HostDrive>,
    to_host: bool,
    host: String,
    destination: Option<MoveDestination>,
    place: Place,
    folder: String,
    /// Whether each part of the source moves, and where.
    parts: Vec<(bool, ItemMove)>,
    /// Folders that the other server could not make, and why.
    folders: Option<(VmFolders, String)>,
    problems: Vec<PlannedProblem>,
    problems_host: VmSettingsHost,
    /// The server that keeps a planned virtual machine until the problems are solved.
    prepared: Option<MoveDestination>,
}

impl MoveDraft {
    fn spec(&self) -> MoveSpec {
        let files = match self.place {
            Place::Host => MoveFiles::HostFolders,
            Place::OneFolder => MoveFiles::OneFolder(self.folder.trim().to_owned()),
            Place::Stay => MoveFiles::Stay,
            Place::Disks | Place::Parts => {
                let parts = self.parts.iter().enumerate();
                let chosen = parts.filter(|(index, (is_chosen, _))| *is_chosen && self.can_choose(*index));
                MoveFiles::Items(chosen.map(|(_, (_, part))| part.clone()).collect())
            }
        };
        MoveSpec {
            source: self.source.clone().unwrap_or_default(),
            destination: self.to_host.then(|| self.destination.clone()).flatten(),
            files,
            folders: self.folders.as_ref().map(|(folders, _)| folders.clone()),
        }
    }

    fn can_choose(&self, index: usize) -> bool {
        let Some((_, part)) = self.parts.get(index) else {
            return false;
        };
        let kind = part.item.kind;
        // A paging file that is used stays on its host.
        let is_used = kind == MoveItemKind::SmartPaging
            && !self.to_host
            && self.source.as_ref().is_some_and(|source| source.is_paging);
        !is_used && (self.place == Place::Parts || kind.is_disk())
    }

    /// The pools and drives of the server that gets the files.
    fn target(&self) -> (&[String], &[HostDrive]) {
        match &self.destination {
            Some(destination) if self.to_host => (&destination.disk_pools, &destination.drives),
            _ => {
                let pools = self.source.as_ref().map_or(&[][..], |source| &source.disk_pools);
                (pools, &self.drives)
            }
        }
    }

    /// The server to browse, when it is not the one that has the virtual machine.
    fn other_host(&self) -> Option<String> {
        let destination = self.destination.as_ref().filter(|_| self.to_host);
        destination.map(|destination| destination.host.clone())
    }

    fn type_problem(&self) -> Option<String> {
        let Some(source) = &self.source else {
            return Some("The virtual machine is still being read.".to_owned());
        };
        if self.to_host && !source.can_migrate {
            return Some("This edition of Windows cannot send virtual machines to other servers.".to_owned());
        }
        (self.to_host && !source.is_migration_enabled)
            .then(|| "Live migrations are off. Turn them on in the Hyper-V settings of this server.".to_owned())
    }

    fn place_problem(&self) -> Option<String> {
        let source = self.source.as_ref()?;
        (self.place == Place::OneFolder && source.uses_pools()).then(|| {
            "The virtual machine has disks in resource pools, which need a folder of their own. Choose folders for \
             each part."
                .to_owned()
        })
    }
}

/// Open the wizard to move a virtual machine.
pub fn open_move_vm_wizard(state: &AppState, server_key: &str, vm_id: &str, vm_name: &str) -> Result<()> {
    let draft = MoveDraft {
        vm_id: vm_id.to_owned(),
        vm_name: vm_name.to_owned(),
        source: None,
        drives: Vec::new(),
        to_host: false,
        host: String::new(),
        destination: None,
        place: Place::default(),
        folder: String::new(),
        parts: Vec::new(),
        folders: None,
        problems: Vec::new(),
        problems_host: VmSettingsHost::default(),
        prepared: None,
    };
    let dialog = Dialog {
        title: format!("Move {vm_name}"),
        size: (820.0, 620.0),
        accept: "Move",
        is_danger: false,
        finishes_early: false,
        pages: vec![
            Page::new("Move Type", type_page).checked(MoveDraft::type_problem),
            Page::new("Server", server_page)
                .shown_if(|draft| draft.to_host)
                .checked(|draft| {
                    let is_missing = draft.host.trim().is_empty();
                    is_missing.then(|| "Enter the name of the other server.".to_owned())
                })
                .then(find_destination),
            Page::new("Files", place_page)
                .checked(MoveDraft::place_problem)
                .then(|form| {
                    // What another choice led to does not apply any more.
                    {
                        let mut draft = form.draft_mut();
                        draft.folders = None;
                        draft.problems.clear();
                    }
                    form.go_on();
                }),
            Page::new("Folder", folder_page)
                .shown_if(|draft| draft.place == Place::OneFolder)
                .checked(|draft| draft.spec().problem().map(str::to_owned)),
            Page::new("Parts", parts_page)
                .shown_if(|draft| draft.place.asks_parts())
                .checked(|draft| {
                    let MoveFiles::Items(items) = draft.spec().files else {
                        return None;
                    };
                    items.is_empty().then(|| "Choose what to move.".to_owned())
                }),
            Page::new("Locations", locations_page)
                .shown_if(|draft| draft.place.asks_parts())
                .checked(|draft| draft.spec().problem().map(str::to_owned)),
            Page::new(FOLDERS_PAGE, folders_page)
                .shown_if(|draft| draft.folders.is_some())
                .checked(|draft| draft.folders.as_ref().and_then(|(folders, _)| folders.problem())),
            Page::new(PROBLEMS_PAGE, problems_page)
                .shown_if(|draft| !draft.problems.is_empty())
                .checked(|draft| answers_problem(&draft.problems, &draft.problems_host)),
            Page::new("Summary", summary_page),
        ],
        submit: start,
    };
    let form = open_dialog(state, server_key, dialog, draft)?;
    form.when_closed(discard)?;

    let id = vm_id.to_owned();
    form.load(
        "Reading the virtual machine…",
        move |client| Box::pin(async move { Ok((client.move_source(&id).await?, client.list_drives().await?)) }),
        |form, (source, drives)| {
            form.change(|draft| {
                let parts = source.items.iter().map(|item| {
                    let part = ItemMove {
                        folder: item.folder().to_owned(),
                        pool: item.pool.clone(),
                        item: item.clone(),
                    };
                    (true, part)
                });
                draft.parts = parts.collect();
                if source.uses_pools() {
                    draft.place = Place::Parts;
                }
                draft.source = Some(source);
                draft.drives = drives;
            });
        },
    );
    Ok(())
}

/// Drop what the other server prepared for a move that does not take place.
fn discard(form: &Form<MoveDraft>) {
    let (prepared, vm_id) = {
        let mut draft = form.draft_mut();
        (draft.prepared.take(), draft.vm_id.clone())
    };
    let Some(destination) = prepared else { return };
    form.state.run(
        &form.server_key,
        Lane::Dedicated,
        "Cleaning up…",
        move |client| Box::pin(async move { client.discard_move(&destination, &vm_id).await }),
        |state, result| {
            if let Err(err) = result {
                state.report_error(format!("The move left a planned virtual machine: {err}"));
            }
        },
    );
}

fn type_page(form: &Form<MoveDraft>) -> Result<()> {
    let (to_host, source) = {
        let draft = form.draft();
        (draft.to_host, draft.source.clone())
    };
    let options = [
        (false, "Move its files to other folders of this server"),
        (true, "Move the virtual machine to another server"),
    ];
    form.choices(&options, &to_host, |draft, value| {
        draft.to_host = value;
        let is_offered = Place::choices(value).iter().any(|(place, ..)| *place == draft.place);
        if !is_offered {
            draft.place = Place::default();
        }
    })?;
    let Some(source) = source else { return Ok(()) };
    if !source.can_migrate {
        form.note("This edition of Windows cannot send virtual machines to other servers.")?;
    } else if !source.is_migration_enabled {
        form.note("To use another server, turn on live migrations in the Hyper-V settings of this one.")?;
    }
    form.note("The virtual machine can go on running meanwhile.")?;
    show_warnings(form, &source, to_host)
}

fn show_warnings(form: &Form<MoveDraft>, source: &MoveSource, to_host: bool) -> Result<()> {
    if source.has_shared_disks {
        form.warning("The virtual machine shares disks with others. These disks do not move.")?;
    }
    if source.has_profile_disks {
        form.warning("The virtual machine has user profile disks of Remote Desktop Services. They do not move.")?;
    }
    if source.is_paging && !to_host {
        form.warning("The smart paging file is used at the moment and stays where it is.")?;
    }
    Ok(())
}

fn server_page(form: &Form<MoveDraft>) -> Result<()> {
    form.note("Both servers are in the same domain or in domains that trust each other, and accept live migrations.")?;
    let host = form.draft().host.clone();
    form.text("Name of the other server:", &host, |draft, value| draft.host = value)?;
    Ok(())
}

fn find_destination(form: &Form<MoveDraft>) {
    // What another server prepared is of no use any more.
    discard(form);
    let host = form.draft().host.trim().to_owned();
    form.prepare(
        format!("Connecting to {host}…"),
        move |client| Box::pin(async move { client.move_destination(&host).await }),
        |form, destination| {
            form.draft_mut().destination = Some(destination);
            form.go_on();
        },
    );
}

fn place_page(form: &Form<MoveDraft>) -> Result<()> {
    let (to_host, place) = {
        let draft = form.draft();
        (draft.to_host, draft.place)
    };
    for (option, label, note) in Place::choices(to_host) {
        form.choices(&[(*option, *label)], &place, |draft, value| draft.place = value)?;
        form.note(note)?;
    }
    Ok(())
}

/// How much room there is, and how much is needed.
fn show_space(form: &Form<MoveDraft>, needed: u64) -> Result<()> {
    let drives: Vec<String> = {
        let draft = form.draft();
        let (_, drives) = draft.target();
        let drives = drives.iter().filter(|drive| drive.size_bytes > 0);
        drives
            .map(|drive| format!("{} {}", drive.name, format_bytes(drive.free_bytes)))
            .collect()
    };
    form.fact("Size of the files", &format_bytes(needed))?;
    form.fact("Free space", &drives.join(", "))
}

fn folder_page(form: &Form<MoveDraft>) -> Result<()> {
    let (folder, other, needed) = {
        let draft = form.draft();
        let needed = draft.source.as_ref().map_or(0, MoveSource::size_bytes);
        (draft.folder.clone(), draft.other_host(), needed)
    };
    form.browse_on(other);
    form.path("New folder:", &folder, PathKind::Folder, |draft, value| {
        draft.folder = value;
    })?;
    show_space(form, needed)
}

fn parts_page(form: &Form<MoveDraft>) -> Result<()> {
    let parts: Vec<(usize, bool, ItemMove)> = {
        let draft = form.draft();
        let parts = draft.parts.iter().enumerate();
        parts
            .filter(|(index, _)| draft.can_choose(*index))
            .map(|(index, (is_chosen, part))| (index, *is_chosen, part.clone()))
            .collect()
    };
    let set_all = |is_chosen: bool| {
        Box::new(move |form: &Form<MoveDraft>| {
            form.change(|draft| {
                for (chosen, _) in &mut draft.parts {
                    *chosen = is_chosen;
                }
            });
        })
    };
    form.buttons(vec![("Select All", set_all(true)), ("Clear All", set_all(false))])?;
    for (index, is_chosen, part) in parts {
        form.check(&part.item.label(), is_chosen, move |draft, value| {
            if let Some((is_chosen, _)) = draft.parts.get_mut(index) {
                *is_chosen = value;
            }
        })?;
        let size = if part.item.size_bytes == 0 {
            String::new()
        } else {
            format!(" ({})", format_bytes(part.item.size_bytes))
        };
        form.note(&format!("{}{size}", part.item.path))?;
    }
    Ok(())
}

fn locations_page(form: &Form<MoveDraft>) -> Result<()> {
    let (parts, pools, other, needed) = {
        let draft = form.draft();
        let parts: Vec<(usize, ItemMove)> = draft
            .parts
            .iter()
            .enumerate()
            .filter(|(index, (is_chosen, _))| *is_chosen && draft.can_choose(*index))
            .map(|(index, (_, part))| (index, part.clone()))
            .collect();
        let needed: u64 = parts.iter().map(|(_, part)| part.item.size_bytes).sum();
        (parts, draft.target().0.to_vec(), draft.other_host(), needed)
    };
    show_space(form, needed)?;
    form.browse_on(other);
    for (index, part) in parts {
        form.heading(&part.item.label())?;
        form.fact("Current folder", part.item.folder())?;
        form.path("New folder:", &part.folder, PathKind::Folder, move |draft, value| {
            if let Some((_, part)) = draft.parts.get_mut(index) {
                part.folder = value;
            }
        })?;
        if part.item.kind.is_disk() {
            let pools: Vec<&str> = pools.iter().map(String::as_str).collect();
            pool_list(form, &pools, &part.pool, move |form, value| {
                form.change(|draft| {
                    if let Some((_, part)) = draft.parts.get_mut(index) {
                        part.pool = value;
                    }
                });
            })?;
        }
    }
    Ok(())
}

fn folders_page(form: &Form<MoveDraft>) -> Result<()> {
    let (folders, other) = {
        let draft = form.draft();
        (draft.folders.clone(), draft.other_host())
    };
    let Some((folders, message)) = folders else {
        return Ok(());
    };
    form.warning(&message)?;
    form.note("The other server could not make the folders of the virtual machine. Choose others.")?;
    form.browse_on(other);
    show_folders(form, &folders, |draft, edit| {
        if let Some((folders, _)) = &mut draft.folders {
            edit(folders);
        }
    })
}

fn problems_page(form: &Form<MoveDraft>) -> Result<()> {
    let (problems, host, other) = {
        let draft = form.draft();
        (draft.problems.clone(), draft.problems_host.clone(), draft.other_host())
    };
    form.browse_on(other);
    show_problems(form, &problems, &host, |draft| &mut draft.problems)
}

fn summary_page(form: &Form<MoveDraft>) -> Result<()> {
    let (spec, name, place) = {
        let draft = form.draft();
        (draft.spec(), draft.vm_name.clone(), draft.place)
    };
    form.fact("Virtual machine", &name)?;
    if let Some(destination) = &spec.destination {
        form.fact("Server", &destination.name)?;
        form.fact("Transfer", destination.method())?;
    }
    let choices = Place::choices(spec.destination.is_some());
    let label = choices.iter().find(|(option, ..)| *option == place);
    form.fact("Files", label.map_or("", |(_, label, _)| label))?;
    show_warnings(form, &spec.source, spec.destination.is_some())?;
    for moved in spec.moves() {
        form.heading(&moved.item.label())?;
        form.fact("From", moved.item.folder())?;
        form.fact("To", &moved.folder)?;
        if !moved.pool.is_empty() {
            form.fact("Resource pool", &moved.pool)?;
        }
    }
    Ok(())
}

fn start(form: &Form<MoveDraft>) {
    let (spec, answers, name) = {
        let draft = form.draft();
        (draft.spec(), draft.problems.clone(), draft.vm_name.clone())
    };
    form.submit_followed(
        format!("Moving {name}…"),
        move |client, follower| Box::pin(async move { client.move_vm(&spec, &answers, &follower).await }),
        move |form, result| {
            // The error is already shown.
            let Ok(outcome) = result else { return };
            match outcome {
                MoveOutcome::Moved => {
                    form.draft_mut().prepared = None;
                    form.state.status_text.set(format!("Moved {name}."));
                    form.close();
                }
                MoveOutcome::Folders { folders, message } => {
                    form.draft_mut().folders = Some((folders, message));
                    form.go_to(FOLDERS_PAGE);
                }
                MoveOutcome::Problems(problems, host) => {
                    {
                        let mut draft = form.draft_mut();
                        let destination = draft.destination.clone();
                        draft.prepared = destination;
                        draft.problems = problems;
                        draft.problems_host = *host;
                    }
                    form.go_to(PROBLEMS_PAGE);
                    form.show_error("The other server cannot run the virtual machine as it is.");
                }
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use hvmanager_core::MoveItem;

    use super::*;

    #[test]
    fn only_what_is_chosen_moves() {
        let part = |kind, is_chosen| {
            let item = MoveItem {
                kind,
                path: r"C:\VMs\a".to_owned(),
                ..Default::default()
            };
            let part = ItemMove {
                item,
                folder: r"D:\VMs".to_owned(),
                pool: String::new(),
            };
            (is_chosen, part)
        };
        let mut draft = MoveDraft {
            vm_id: String::new(),
            vm_name: String::new(),
            source: Some(MoveSource {
                is_paging: true,
                ..Default::default()
            }),
            drives: Vec::new(),
            to_host: false,
            host: String::new(),
            destination: None,
            place: Place::Parts,
            folder: String::new(),
            parts: vec![
                part(MoveItemKind::Disk, true),
                part(MoveItemKind::Disk, false),
                part(MoveItemKind::Configuration, true),
                part(MoveItemKind::SmartPaging, true),
            ],
            folders: None,
            problems: Vec::new(),
            problems_host: VmSettingsHost::default(),
            prepared: None,
        };
        let kinds = |draft: &MoveDraft| -> Vec<MoveItemKind> {
            let moves = draft.spec().moves();
            moves.iter().map(|moved| moved.item.kind).collect()
        };
        assert_eq!(kinds(&draft), [MoveItemKind::Disk, MoveItemKind::Configuration]);
        draft.place = Place::Disks;
        assert_eq!(kinds(&draft), [MoveItemKind::Disk]);
        draft.place = Place::Parts;
        draft.to_host = true;
        draft.destination = Some(MoveDestination::default());
        assert_eq!(kinds(&draft).len(), 3);
    }
}
