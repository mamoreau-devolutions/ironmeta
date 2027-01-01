//! What can be done with virtual machines and checkpoints in the state they are in.

use super::{CheckpointNode, CheckpointPolicy, ReplicationState, VmState, VmSummary};
use crate::console::EnhancedSession;

/// The second value of `OperationalStatus` while the disks of a virtual machine are copied to another place.
const MOVES_STORAGE: u16 = 32778;
/// The same, at the end of the move, when it can no longer be undone.
const ENDS_STORAGE_MOVE: u16 = 32779;
/// In `OperationalStatus` when the host lost the storage of a virtual machine.
const LOST_STORAGE: u16 = 32795;

/// An action on virtual machines, in the order of menus. Those of replication are in [`super::ReplicationAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VmAction {
    Connect,
    /// Connects after the user has changed the options of the enhanced session.
    EditSession,
    Settings,
    Upgrade,
    Start,
    TurnOff,
    ShutDown,
    /// Asks the guest to restart.
    Restart,
    Save,
    Pause,
    Resume,
    Reset,
    Checkpoint,
    Revert,
    Move,
    Export,
    Rename,
    Delete,
    DeleteSavedState,
    CancelTask,
}

impl VmAction {
    pub const ALL: [Self; 20] = [
        Self::Connect,
        Self::EditSession,
        Self::Settings,
        Self::Upgrade,
        Self::Start,
        Self::TurnOff,
        Self::ShutDown,
        Self::Restart,
        Self::Save,
        Self::Pause,
        Self::Resume,
        Self::Reset,
        Self::Checkpoint,
        Self::Revert,
        Self::Move,
        Self::Export,
        Self::Rename,
        Self::Delete,
        Self::DeleteSavedState,
        Self::CancelTask,
    ];

    /// Whether it makes sense for several virtual machines at once.
    pub const fn is_for_several(self) -> bool {
        !matches!(
            self,
            Self::EditSession | Self::Upgrade | Self::Revert | Self::Move | Self::Rename | Self::CancelTask
        )
    }

    /// Actions with the same number belong together: a menu has a separator between two numbers.
    pub const fn group(self) -> u8 {
        match self {
            Self::Connect | Self::EditSession => 0,
            Self::Settings | Self::Upgrade => 1,
            Self::Start | Self::TurnOff | Self::ShutDown | Self::Restart | Self::Save => 2,
            Self::Pause | Self::Resume | Self::Reset => 3,
            Self::Checkpoint | Self::Revert => 4,
            Self::Move | Self::Export | Self::Rename | Self::Delete | Self::DeleteSavedState => 5,
            Self::CancelTask => 6,
        }
    }

    /// The actions for a selection: with several virtual machines, those that at least one of them allows.
    pub fn for_selection(selection: &[VmSummary]) -> Vec<Self> {
        let is_offered = |action: &Self| {
            (selection.len() == 1 || action.is_for_several()) && selection.iter().any(|vm| vm.allows(*action))
        };
        Self::ALL.into_iter().filter(is_offered).collect()
    }
}

/// An action on a checkpoint, in the order of menus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckpointAction {
    Settings,
    Apply,
    Export,
    Rename,
    Delete,
    DeleteSubtree,
}

impl CheckpointAction {
    pub const ALL: [Self; 6] = [
        Self::Settings,
        Self::Apply,
        Self::Export,
        Self::Rename,
        Self::Delete,
        Self::DeleteSubtree,
    ];
}

/// How the host sees a virtual machine, which limits what can be done with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Condition {
    Normal,
    /// Its disks are being moved.
    StorageMove,
    /// The same, when it cannot be undone anymore.
    EndOfStorageMove,
    /// Its configuration cannot be read.
    Degraded,
    /// The host lost a part of it, such as its storage.
    Failing,
    /// An operation runs on it, or its condition is not known.
    Busy,
}

impl VmSummary {
    fn condition(&self) -> Condition {
        let second = self.operational_status.get(1).copied();
        match self.operational_status.first().copied() {
            _ if !self.is_healthy() => match self.operational_status.first() {
                Some(3) => Condition::Degraded,
                Some(5 | 16) => Condition::Failing,
                _ => Condition::Busy,
            },
            _ => match second {
                Some(MOVES_STORAGE) => Condition::StorageMove,
                Some(ENDS_STORAGE_MOVE) => Condition::EndOfStorageMove,
                _ => Condition::Normal,
            },
        }
    }

    /// Whether the host has nothing to complain about: it is fine, stopped or dormant.
    pub fn is_healthy(&self) -> bool {
        matches!(self.operational_status.first(), None | Some(2 | 10 | 15))
    }

    /// Whether the host lost its storage.
    pub fn is_critical(&self) -> bool {
        self.operational_status.contains(&LOST_STORAGE)
    }

    /// The state as people read it.
    pub fn state_label(&self) -> String {
        let label = self.state.label();
        if self.is_critical() {
            format!("{label} (critical)")
        } else {
            label.to_owned()
        }
    }

    /// Whether a new checkpoint can be taken.
    pub fn can_take_checkpoint(&self) -> bool {
        self.allows(VmAction::Checkpoint)
    }

    /// Whether it has a state in which it stays.
    fn is_settled(&self) -> bool {
        let state = self.state;
        state.is_running() || state.is_paused() || self.has_stopped()
    }

    /// Whether it is off, with or without a saved state.
    fn has_stopped(&self) -> bool {
        self.state.is_off() || self.state.is_saved() || self.state == VmState::Hibernated
    }

    pub fn allows(&self, action: VmAction) -> bool {
        use VmAction as A;
        let (is_running, is_paused) = (self.state.is_running(), self.state.is_paused());
        let is_on = is_running || is_paused;
        if action == A::CancelTask {
            return self.task.as_ref().is_some_and(|task| task.is_cancellable);
        }
        match self.condition() {
            Condition::Busy => matches!(action, A::Connect | A::Settings),
            condition @ (Condition::Degraded | Condition::Failing) => match action {
                A::Connect => true,
                A::Settings => condition == Condition::Failing,
                A::TurnOff => !self.state.is_off() && !self.state.is_saved(),
                A::Delete => !is_on,
                _ => false,
            },
            Condition::EndOfStorageMove => match action {
                A::Connect | A::Settings => true,
                A::TurnOff | A::Reset => is_on,
                A::ShutDown | A::Restart | A::Pause => is_running,
                A::Resume => is_paused,
                _ => false,
            },
            condition @ (Condition::Normal | Condition::StorageMove) => match action {
                A::Connect | A::Settings => true,
                A::EditSession => is_running && self.enhanced_session == EnhancedSession::Ready,
                A::Start => self.has_stopped(),
                A::TurnOff | A::Save | A::Reset => is_on,
                A::ShutDown | A::Restart | A::Pause => is_running,
                A::Resume => is_paused,
                A::DeleteSavedState => self.state.is_saved(),
                _ if condition == Condition::StorageMove => false,
                A::Export | A::Rename => self.is_settled(),
                A::Delete => self.has_stopped(),
                // A fast saved machine cannot do the rest.
                _ if self.state == VmState::FastSaved => false,
                A::Upgrade => self.is_upgradable && self.has_stopped(),
                A::Checkpoint => match self.checkpoint_policy {
                    CheckpointPolicy::Disabled => false,
                    CheckpointPolicy::ProductionOnly => self.can_make_production_checkpoint,
                    CheckpointPolicy::ProductionOrStandard | CheckpointPolicy::Standard => self.is_settled(),
                },
                A::Revert => {
                    let replication = self.replication.relationship.state;
                    self.checkpoint_count > 0
                        && self.is_settled()
                        && !matches!(
                            replication,
                            ReplicationState::FailedOver | ReplicationState::FailoverCommitted
                        )
                }
                A::Move => self.is_settled(),
                A::CancelTask => false,
            },
        }
    }

    pub fn allows_for(&self, checkpoint: &CheckpointNode, action: CheckpointAction) -> bool {
        use CheckpointAction as A;
        // The host makes and deletes those of replicas itself.
        if checkpoint.is_of_replica() {
            return false;
        }
        match action {
            A::Settings | A::Rename => true,
            _ if !self.is_healthy() => false,
            A::Export => self.is_settled(),
            A::Apply | A::Delete => !checkpoint.is_of_recovery(),
            A::DeleteSubtree => !checkpoint.is_of_recovery() && checkpoint.has_children,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::VmTask;

    fn vm(state: VmState) -> VmSummary {
        VmSummary {
            state,
            operational_status: vec![2],
            ..VmSummary::default()
        }
    }

    fn actions(vm: &VmSummary) -> Vec<VmAction> {
        VmAction::for_selection(std::slice::from_ref(vm))
    }

    #[test]
    fn a_running_machine_is_not_deleted_or_started() {
        let allowed = actions(&vm(VmState::Running));
        use VmAction as A;
        assert_eq!(
            allowed,
            [
                A::Connect,
                A::Settings,
                A::TurnOff,
                A::ShutDown,
                A::Restart,
                A::Save,
                A::Pause,
                A::Reset,
                A::Checkpoint,
                A::Move,
                A::Export,
                A::Rename
            ]
        );
    }

    #[test]
    fn a_saved_machine_can_lose_its_state_but_a_machine_that_is_off_has_none() {
        assert!(vm(VmState::Saved).allows(VmAction::DeleteSavedState));
        assert!(!vm(VmState::Off).allows(VmAction::DeleteSavedState));
        assert!(!vm(VmState::FastSaved).allows(VmAction::Move));
        assert!(vm(VmState::FastSaved).allows(VmAction::Delete));
    }

    #[test]
    fn a_transition_leaves_only_what_always_works() {
        for state in [VmState::Starting, VmState::Saving, VmState::Stopping] {
            assert_eq!(actions(&vm(state)), [VmAction::Connect, VmAction::Settings]);
        }
    }

    #[test]
    fn a_storage_move_keeps_the_power_actions() {
        let mut moving = vm(VmState::Running);
        moving.operational_status = vec![2, MOVES_STORAGE];
        assert!(moving.allows(VmAction::Save));
        assert!(!moving.allows(VmAction::Checkpoint));
        moving.operational_status = vec![2, ENDS_STORAGE_MOVE];
        assert!(!moving.allows(VmAction::Save));
        assert!(moving.allows(VmAction::TurnOff));
    }

    #[test]
    fn a_machine_without_storage_can_be_turned_off_or_deleted() {
        let mut lost = vm(VmState::Running);
        lost.operational_status = vec![16, LOST_STORAGE];
        assert_eq!(lost.state_label(), "Running (critical)");
        assert_eq!(
            actions(&lost),
            [VmAction::Connect, VmAction::Settings, VmAction::TurnOff]
        );
        lost.state = VmState::Off;
        assert_eq!(
            actions(&lost),
            [VmAction::Connect, VmAction::Settings, VmAction::Delete]
        );
    }

    #[test]
    fn several_machines_offer_what_one_of_them_allows() {
        let mut off = vm(VmState::Off);
        off.checkpoint_count = 1;
        off.is_upgradable = true;
        assert!(actions(&off).contains(&VmAction::Revert));
        let mut running = vm(VmState::Running);
        running.task = Some(VmTask {
            is_cancellable: true,
            ..VmTask::default()
        });
        assert_eq!(actions(&running).last(), Some(&VmAction::CancelTask));

        let together = VmAction::for_selection(&[off, running]);
        for action in [VmAction::Start, VmAction::TurnOff, VmAction::Delete] {
            assert!(together.contains(&action), "{action:?}");
        }
        for action in [
            VmAction::Revert,
            VmAction::Upgrade,
            VmAction::Rename,
            VmAction::CancelTask,
        ] {
            assert!(!together.contains(&action), "{action:?}");
        }
    }

    #[test]
    fn checkpoints_of_the_host_are_left_alone() {
        let machine = vm(VmState::Off);
        let allowed = |kind: &str| {
            let checkpoint = CheckpointNode {
                kind: kind.to_owned(),
                ..CheckpointNode::default()
            };
            let is_allowed = |action: &CheckpointAction| machine.allows_for(&checkpoint, *action);
            CheckpointAction::ALL.into_iter().filter(is_allowed).collect::<Vec<_>>()
        };
        use CheckpointAction as A;
        assert_eq!(
            allowed("Realized"),
            [A::Settings, A::Apply, A::Export, A::Rename, A::Delete]
        );
        assert_eq!(allowed("Recovery"), [A::Settings, A::Export, A::Rename]);
        assert_eq!(allowed("Replica:Standard"), []);
    }
}
