//! What stops a host from taking a virtual machine, and the controls to solve it. The Import and Move wizards show it.

use hvmanager_core::{Fix, MemorySettings, PlannedProblem, VmFolders, VmSettingsHost};
use rustolonia::Result;

use super::browse::{PathKind, VHD_FILES};
use super::form::Form;
use super::vm_settings::pool_list;

const PROCESSOR_POOL: &str = "Microsoft:Hyper-V:Processor";
const MEMORY_POOL: &str = "Microsoft:Hyper-V:Memory";
const FIBRE_CHANNEL_POOL: &str = "Microsoft:Hyper-V:FibreChannel Connection";

/// The problems of a draft.
pub(super) type ProblemsOf<D> = fn(&mut D) -> &mut Vec<PlannedProblem>;

/// Why the answers cannot be used yet.
pub(super) fn answers_problem(problems: &[PlannedProblem], host: &VmSettingsHost) -> Option<String> {
    problems.iter().find_map(|problem| {
        let text = problem.problem(host)?;
        Some(format!("{}: {text}", problem.title()))
    })
}

/// A page with every problem and the controls to solve it.
pub(super) fn show_problems<D: 'static>(
    form: &Form<D>,
    problems: &[PlannedProblem],
    host: &VmSettingsHost,
    of: ProblemsOf<D>,
) -> Result<()> {
    let server = if host.name.is_empty() { "The server" } else { &host.name };
    form.note(&format!(
        "{server} cannot run the virtual machine as it is. Choose what to do about each problem."
    ))?;
    for (index, problem) in problems.iter().enumerate() {
        let title = if problem.owner.is_empty() {
            problem.title().to_owned()
        } else {
            format!("{} — {}", problem.title(), problem.owner)
        };
        form.heading(&title)?;
        for message in &problem.messages {
            form.warning(message)?;
        }
        show_fix(form, &problem.fix, host, Answer { of, index })?;
    }
    Ok(())
}

/// The answer to a problem, in the draft.
struct Answer<D: 'static> {
    of: ProblemsOf<D>,
    index: usize,
}

impl<D: 'static> Clone for Answer<D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<D: 'static> Copy for Answer<D> {}

impl<D: 'static> Answer<D> {
    fn edit(self, draft: &mut D, edit: impl FnOnce(&mut Fix)) {
        if let Some(problem) = (self.of)(draft).get_mut(self.index) {
            edit(&mut problem.fix);
        }
    }
}

fn show_fix<D: 'static>(form: &Form<D>, fix: &Fix, host: &VmSettingsHost, answer: Answer<D>) -> Result<()> {
    match fix {
        Fix::DiscardSavedState { is_accepted } => {
            form.check("Discard the saved state", *is_accepted, move |draft, value| {
                answer.edit(draft, |fix| {
                    if let Fix::DiscardSavedState { is_accepted } = fix {
                        *is_accepted = value;
                    }
                });
            })?;
            form.note("What was in memory is lost, as when a computer loses power.")
        }
        Fix::Groups { ids, is_accepted } => {
            let label = format!("Leave the groups that this server does not have ({})", ids.len());
            form.check(&label, *is_accepted, move |draft, value| {
                answer.edit(draft, |fix| {
                    if let Fix::Groups { is_accepted, .. } = fix {
                        *is_accepted = value;
                    }
                });
            })?;
            Ok(())
        }
        Fix::Checkpoints { folder, removes } => {
            remove_choice(form, "Look for them in a folder", "Remove them", *removes, answer)?;
            if *removes {
                return Ok(());
            }
            let set = move |draft: &mut D, value| {
                answer.edit(draft, |fix| {
                    if let Fix::Checkpoints { folder, .. } = fix {
                        *folder = value;
                    }
                });
            };
            form.path("Folder of the checkpoints:", folder, PathKind::Folder, set)
        }
        Fix::Disk { file, pool, removes } => {
            remove_choice(form, "Use this file", "Remove the disk", *removes, answer)?;
            if *removes {
                return Ok(());
            }
            form.path("Virtual hard disk:", file, VHD_FILES, move |draft, value| {
                answer.edit(draft, |fix| {
                    if let Fix::Disk { file, .. } = fix {
                        *file = value;
                    }
                });
            })?;
            show_pool(form, host, VmSettingsHost::DISK_POOL, pool, answer)
        }
        Fix::FibreChannel { pool, removes } => {
            remove_choice(form, "Connect it", "Remove the adapter", *removes, answer)?;
            if *removes {
                return Ok(());
            }
            show_pool(form, host, FIBRE_CHANNEL_POOL, pool, answer)
        }
        Fix::Processors { count, pool } => {
            let most = u64::from(host.logical_processors.max(1));
            let set = move |draft: &mut D, value| {
                answer.edit(draft, |fix| {
                    if let Fix::Processors { count, .. } = fix {
                        *count = u32::try_from(value).unwrap_or(u32::MAX);
                    }
                });
            };
            form.number("Virtual processors:", u64::from(*count).clamp(1, most), 1..=most, set)?;
            show_pool(form, host, PROCESSOR_POOL, pool, answer)
        }
        Fix::Memory { settings, pool } => {
            show_memory(form, settings, host, answer)?;
            show_pool(form, host, MEMORY_POOL, pool, answer)
        }
        Fix::Network { switch, pool } => {
            // One excludes the other.
            if pool.is_empty() {
                show_switches(form, host, switch, answer)?;
            }
            if switch.is_empty() {
                show_pool(form, host, VmSettingsHost::NETWORK_POOL, pool, answer)?;
            }
            Ok(())
        }
        Fix::Folders(folders) => show_folders(form, folders, move |draft, edit| {
            answer.edit(draft, |fix| {
                if let Fix::Folders(folders) = fix {
                    edit(folders);
                }
            });
        }),
        Fix::None => form.note("This cannot be solved here. Solve it on the servers, then try again."),
    }
}

fn remove_choice<D: 'static>(form: &Form<D>, keep: &str, remove: &str, removes: bool, answer: Answer<D>) -> Result<()> {
    form.choices(&[(false, keep), (true, remove)], &removes, move |draft, value| {
        answer.edit(draft, |fix| {
            if let Fix::Checkpoints { removes, .. } | Fix::Disk { removes, .. } | Fix::FibreChannel { removes, .. } =
                fix
            {
                *removes = value;
            }
        });
    })
}

fn show_pool<D: 'static>(
    form: &Form<D>,
    host: &VmSettingsHost,
    kind: &str,
    current: &str,
    answer: Answer<D>,
) -> Result<()> {
    pool_list(form, &host.pools_of(kind), current, move |form, value| {
        form.change(|draft| {
            answer.edit(draft, |fix| {
                if let Fix::Disk { pool, .. }
                | Fix::Processors { pool, .. }
                | Fix::Memory { pool, .. }
                | Fix::Network { pool, .. }
                | Fix::FibreChannel { pool, .. } = fix
                {
                    *pool = value;
                }
            });
        });
    })
}

fn show_switches<D: 'static>(form: &Form<D>, host: &VmSettingsHost, current: &str, answer: Answer<D>) -> Result<()> {
    let mut names = vec!["Not connected".to_owned()];
    names.extend(host.switches.iter().map(|switch| switch.name.clone()));
    let ids: Vec<String> = host.switches.iter().map(|switch| switch.id.clone()).collect();
    let selected = ids.iter().position(|id| id == current).map_or(0, |index| index + 1);
    form.select("Virtual switch:", &names, Some(selected), move |form, index| {
        let chosen = index.checked_sub(1).and_then(|index| ids.get(index));
        let chosen = chosen.cloned().unwrap_or_default();
        form.change(|draft| {
            answer.edit(draft, |fix| {
                if let Fix::Network { switch, .. } = fix {
                    *switch = chosen;
                }
            });
        });
    })?;
    Ok(())
}

fn show_memory<D: 'static>(
    form: &Form<D>,
    settings: &MemorySettings,
    host: &VmSettingsHost,
    answer: Answer<D>,
) -> Result<()> {
    let edit = move |draft: &mut D, edit: &dyn Fn(&mut MemorySettings)| {
        answer.edit(draft, |fix| {
            if let Fix::Memory { settings, .. } = fix {
                edit(settings);
            }
        });
    };
    let (least, most) = host.memory_range_mb;
    let range = least..=most.max(least);
    form.number(
        "Startup memory (MB):",
        settings.startup_mb,
        range.clone(),
        move |draft, value| edit(draft, &|memory| memory.startup_mb = value),
    )?;
    form.toggle("Dynamic memory", settings.is_dynamic, move |draft, value| {
        edit(draft, &|memory| memory.is_dynamic = value);
    })?;
    if settings.is_dynamic {
        form.number(
            "Minimum memory (MB):",
            settings.minimum_mb,
            range.clone(),
            move |draft, value| edit(draft, &|memory| memory.minimum_mb = value),
        )?;
        form.number(
            "Maximum memory (MB):",
            settings.maximum_mb,
            range,
            move |draft, value| edit(draft, &|memory| memory.maximum_mb = value),
        )?;
    }
    Ok(())
}

/// The folders of a virtual machine, except that of its disks.
pub(super) fn show_folders<D: 'static>(
    form: &Form<D>,
    folders: &VmFolders,
    edit: impl Fn(&mut D, &dyn Fn(&mut VmFolders)) + Copy + 'static,
) -> Result<()> {
    form.path(
        "Configuration:",
        &folders.configuration,
        PathKind::Folder,
        move |draft, value| edit(draft, &|folders| folders.configuration.clone_from(&value)),
    )?;
    form.path(
        "Checkpoints:",
        &folders.checkpoints,
        PathKind::Folder,
        move |draft, value| edit(draft, &|folders| folders.checkpoints.clone_from(&value)),
    )?;
    form.path(
        "Smart paging file:",
        &folders.smart_paging,
        PathKind::Folder,
        move |draft, value| edit(draft, &|folders| folders.smart_paging.clone_from(&value)),
    )
}
