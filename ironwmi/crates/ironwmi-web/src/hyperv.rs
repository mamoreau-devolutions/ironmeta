//! The JavaScript API of Hyper-V: `session.hyperv()`.

use core::future::Future;
use core::time::Duration;
use std::rc::{Rc, Weak};

use ironwmi_async::connector::RowClient;
use ironwmi_async::{Checkpoint, Clock, HyperV, JmuxConnect, JobStatus, MachineAction, MachineSummary, WmiClient};
use js_sys::{Array, Function, Object, Uint8ClampedArray};
use wasm_bindgen::prelude::*;

use crate::dcom::error;
use crate::web::set;

struct BrowserClock;

impl Clock for BrowserClock {
    fn now() -> Duration {
        Duration::from_secs_f64(js_sys::Date::now() / 1000.0)
    }

    fn sleep(time: Duration) -> impl Future<Output = ()> {
        gloo_timers::future::sleep(time)
    }
}

/// The virtual machines of a server. They are named by `id`, the GUID that `machines` gives. The calls that change
/// something resolve when Hyper-V has done it; `onProgress` gets `{ state, percentComplete, description }` of the job.
#[wasm_bindgen]
#[derive(Debug, Clone)]
pub struct WmiHyperV {
    /// The session closes also while this is there.
    client: Weak<WmiClient<JmuxConnect>>,
}

impl WmiHyperV {
    pub(crate) fn new(client: &Rc<WmiClient<JmuxConnect>>) -> Self {
        Self {
            client: Rc::downgrade(client),
        }
    }

    fn client(&self) -> Result<Rc<WmiClient<JmuxConnect>>, JsValue> {
        self.client.upgrade().ok_or_else(|| error("the session is closed"))
    }
}

/// The machine `id`, which must be there.
async fn machine<C: RowClient<Error = ironwmi_async::Error>>(
    hyperv: &mut HyperV<C>,
    id: &str,
) -> Result<ironwmi_async::VirtualMachine, JsValue> {
    let machine = hyperv.machine(id).await.map_err(error)?;
    machine.ok_or_else(|| error(format!("the server has no virtual machine {id}")))
}

async fn checkpoint<C: RowClient<Error = ironwmi_async::Error>>(
    hyperv: &mut HyperV<C>,
    id: &str,
    checkpoint: &str,
) -> Result<Checkpoint, JsValue> {
    let machine = machine(hyperv, id).await?;
    let checkpoints = hyperv.checkpoints(&machine).await.map_err(error)?;
    let found = checkpoints.into_iter().find(|c| c.id == checkpoint);
    found.ok_or_else(|| error(format!("the virtual machine has no checkpoint {checkpoint}")))
}

#[wasm_bindgen]
impl WmiHyperV {
    /// The machines with what a list shows: `{ id, name, state, processors, processorLoad, memory, availableMemory, uptime,
    /// status, statusDescriptions, system }`. `state`: 2 is running, 3 is off, 6 is saved, 9 is paused. `memory` is in MB,
    /// `processorLoad` and `availableMemory` (null without dynamic memory) in percent, `uptime` in milliseconds.
    pub async fn machines(&self) -> Result<Array, JsValue> {
        let client = self.client()?;
        let summaries = client.hyperv::<BrowserClock>().summaries().await.map_err(error)?;
        Ok(summaries.iter().map(summary_to_js).collect())
    }

    /// Changes the state of a machine: `start` (also resumes it), `turnOff` (cuts its power), `save`, `pause` or `reset`.
    pub async fn request(&self, id: String, action: String, on_progress: Option<Function>) -> Result<(), JsValue> {
        let action = match action.as_str() {
            "start" => MachineAction::Start,
            "turnOff" => MachineAction::TurnOff,
            "save" => MachineAction::Save,
            "pause" => MachineAction::Pause,
            "reset" => MachineAction::Reset,
            other => return Err(error(format!("unknown action {other}"))),
        };
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let machine = machine(&mut hyperv, &id).await?;
        let result = hyperv.request(&machine, action, progress(on_progress)).await;
        result.map_err(error)
    }

    /// Asks the system of a machine to shut down; `force` also when it is locked. Resolves when it has begun: `machines`
    /// tells when it is off.
    #[wasm_bindgen(js_name = shutDown)]
    pub async fn shut_down(&self, id: String, force: bool, reason: Option<String>) -> Result<(), JsValue> {
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let machine = machine(&mut hyperv, &id).await?;
        let reason = reason.unwrap_or_default();
        hyperv.shut_down(&machine, force, &reason).await.map_err(error)
    }

    /// Asks the system of a machine to restart, as `shutDown`.
    pub async fn restart(&self, id: String, force: bool, reason: Option<String>) -> Result<(), JsValue> {
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let machine = machine(&mut hyperv, &id).await?;
        let reason = reason.unwrap_or_default();
        hyperv.restart(&machine, force, &reason).await.map_err(error)
    }

    /// The screen of a machine: `{ width, height, data }`, `data` being that of an `ImageData` of a canvas; null when it has
    /// none.
    pub async fn thumbnail(&self, id: String, width: u16, height: u16) -> Result<JsValue, JsValue> {
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let machine = machine(&mut hyperv, &id).await?;
        let Some(picture) = hyperv.thumbnail(&machine, width, height).await.map_err(error)? else {
            return Ok(JsValue::NULL);
        };
        let object = Object::new();
        set(&object, "width", &picture.width.into());
        set(&object, "height", &picture.height.into());
        set(&object, "data", &Uint8ClampedArray::from(picture.to_rgba().as_slice()));
        Ok(object.into())
    }

    /// The checkpoints of a machine in the order of their tree: `{ id, name, parent, depth, isCurrent, isAutomatic, kind }`.
    pub async fn checkpoints(&self, id: String) -> Result<Array, JsValue> {
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let machine = machine(&mut hyperv, &id).await?;
        let checkpoints = hyperv.checkpoints(&machine).await.map_err(error)?;
        let tree = Checkpoint::tree(&checkpoints).into_iter();
        Ok(tree
            .map(|(depth, checkpoint)| checkpoint_to_js(checkpoint, depth))
            .collect())
    }

    /// Makes a checkpoint, of the kind that the machine is set to; resolves to its id. Without `name`, Hyper-V names it.
    #[wasm_bindgen(js_name = createCheckpoint)]
    pub async fn create_checkpoint(
        &self,
        id: String,
        name: Option<String>,
        on_progress: Option<Function>,
    ) -> Result<String, JsValue> {
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let machine = machine(&mut hyperv, &id).await?;
        let made = hyperv
            .create_checkpoint(&machine, name.as_deref(), progress(on_progress))
            .await;
        Ok(made.map_err(error)?.id)
    }

    /// Takes a machine, which is off or saved, back to a checkpoint: what it did since is lost.
    #[wasm_bindgen(js_name = applyCheckpoint)]
    pub async fn apply_checkpoint(
        &self,
        id: String,
        checkpoint_id: String,
        on_progress: Option<Function>,
    ) -> Result<(), JsValue> {
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let found = checkpoint(&mut hyperv, &id, &checkpoint_id).await?;
        let result = hyperv.apply_checkpoint(&found, progress(on_progress)).await;
        result.map_err(error)
    }

    /// Deletes a checkpoint, and with `tree` those that were made from it.
    #[wasm_bindgen(js_name = deleteCheckpoint)]
    pub async fn delete_checkpoint(
        &self,
        id: String,
        checkpoint_id: String,
        tree: bool,
        on_progress: Option<Function>,
    ) -> Result<(), JsValue> {
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let found = checkpoint(&mut hyperv, &id, &checkpoint_id).await?;
        let result = hyperv.delete_checkpoint(&found, tree, progress(on_progress)).await;
        result.map_err(error)
    }

    #[wasm_bindgen(js_name = renameCheckpoint)]
    pub async fn rename_checkpoint(&self, id: String, checkpoint_id: String, name: String) -> Result<(), JsValue> {
        let client = self.client()?;
        let mut hyperv = client.hyperv::<BrowserClock>();
        let found = checkpoint(&mut hyperv, &id, &checkpoint_id).await?;
        let result = hyperv.rename_checkpoint(&found, &name, progress(None)).await;
        result.map_err(error)
    }
}

/// Gives each state of a job to `function`. What it throws is its own.
fn progress(function: Option<Function>) -> impl FnMut(&JobStatus) {
    move |status| {
        if let Some(function) = &function {
            let object = Object::new();
            set(&object, "state", &status.state.into());
            set(&object, "percentComplete", &status.percent_complete.into());
            set(&object, "description", &JsValue::from_str(&status.description));
            if function.call1(&JsValue::NULL, &object).is_err() {
                tracing::debug!("the callback for the progress of a job failed");
            }
        }
    }
}

fn summary_to_js(summary: &MachineSummary) -> JsValue {
    let object = Object::new();
    set(&object, "id", &JsValue::from_str(&summary.id));
    set(&object, "name", &JsValue::from_str(&summary.name));
    set(&object, "state", &summary.state.into());
    set(&object, "processors", &summary.processors.into());
    set(&object, "processorLoad", &summary.processor_load.into());
    #[expect(clippy::cast_precision_loss, reason = "megabytes, far below 2^53")]
    set(&object, "memory", &JsValue::from_f64(summary.memory as f64));
    let available = summary.available_memory.map_or(JsValue::NULL, JsValue::from);
    set(&object, "availableMemory", &available);
    let uptime = (summary.uptime.as_secs_f64() * 1000.0).round();
    set(&object, "uptime", &JsValue::from_f64(uptime));
    let status: Array = summary.status.iter().map(|status| JsValue::from(*status)).collect();
    set(&object, "status", &status);
    let descriptions = summary.status_descriptions.iter();
    let descriptions: Array = descriptions.map(|text| JsValue::from_str(text)).collect();
    set(&object, "statusDescriptions", &descriptions);
    set(&object, "system", &JsValue::from_str(&summary.system));
    object.into()
}

fn checkpoint_to_js(checkpoint: &Checkpoint, depth: usize) -> JsValue {
    let object = Object::new();
    set(&object, "id", &JsValue::from_str(&checkpoint.id));
    set(&object, "name", &JsValue::from_str(&checkpoint.name));
    let parent = checkpoint.parent.as_deref().map_or(JsValue::NULL, JsValue::from_str);
    set(&object, "parent", &parent);
    set(&object, "depth", &depth.into());
    set(&object, "isCurrent", &checkpoint.is_current.into());
    set(&object, "isAutomatic", &checkpoint.is_automatic.into());
    set(&object, "kind", &JsValue::from_str(&checkpoint.kind));
    object.into()
}
