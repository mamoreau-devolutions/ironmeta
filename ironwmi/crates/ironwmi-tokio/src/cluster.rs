//! Failover clusters (`root\MSCluster`): what the nodes and the virtual machines need to be found.

use ironwmi_connector::RowClient;
use ironwmi_wmio::CimValue;

use crate::client::WmiClient;
use crate::error::Result;
use crate::row::Row;

/// A failover cluster, as one of its nodes tells. Over DCOM the namespace needs packet privacy, which the clients use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverCluster {
    pub name: String,
    /// The DNS domain; empty before Windows Server 2012.
    pub domain: String,
    pub nodes: Vec<ClusterNode>,
    /// The virtual machines of all the nodes.
    pub machines: Vec<ClusterMachine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterNode {
    /// Its name, without the domain.
    pub name: String,
    /// 0 is up, 1 is down, 2 is paused, 3 is joining.
    pub state: u32,
}

/// A virtual machine that a cluster keeps running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterMachine {
    /// The GUID in capitals: [`crate::VirtualMachine::id`].
    pub id: String,
    /// The name of its resource, such as `Virtual Machine web`.
    pub resource: String,
    /// The node that has it now: [`ClusterNode::name`].
    pub node: String,
    /// The state of its resource: 2 is online, 3 is offline, 4 is failed.
    pub state: u32,
}

impl WmiClient {
    /// The cluster that the server is a node of; None when it is of none. The client is on the namespace `root\MSCluster`,
    /// which a server without the feature does not have.
    pub async fn failover_cluster(&self) -> Result<Option<FailoverCluster>> {
        read(self).await
    }
}

#[cfg(feature = "winrm")]
impl crate::WinRmClient {
    /// As [`WmiClient::failover_cluster`].
    pub async fn failover_cluster(&mut self) -> Result<Option<FailoverCluster>> {
        read(self).await
    }
}

#[cfg(feature = "winrm")]
impl crate::WmiQueryClient {
    /// The cluster that the server is a node of; None when it is of none, or does not have the feature. The namespace of the
    /// client does not matter.
    pub async fn failover_cluster(&mut self) -> Result<Option<FailoverCluster>> {
        let client = crate::access::InNamespace {
            client: self,
            namespace: "root\\MSCluster".to_owned(),
        };
        match read(client).await {
            Err(error) if error.cim_status() == crate::CimStatus::INVALID_NAMESPACE => Ok(None),
            result => result,
        }
    }
}

async fn read(mut client: impl RowClient<Error = crate::Error>) -> Result<Option<FailoverCluster>> {
    let clusters = client.rows("SELECT * FROM MSCluster_Cluster").await?;
    let Some(cluster) = clusters.first() else {
        return Ok(None);
    };
    let nodes = client.rows("SELECT * FROM MSCluster_Node").await?;
    let query = "SELECT * FROM MSCluster_Resource WHERE Type='Virtual Machine'";
    let machines = client.rows(query).await?;
    let domain = cluster.text("Fqdn").split_once('.');
    Ok(Some(FailoverCluster {
        name: cluster.text("Name").to_owned(),
        domain: domain.map(|(_, domain)| domain.to_owned()).unwrap_or_default(),
        nodes: nodes.iter().map(node).collect(),
        machines: machines.iter().filter_map(machine).collect(),
    }))
}

fn node(row: &Row) -> ClusterNode {
    ClusterNode {
        name: row.text("Name").to_owned(),
        // Without a value, as one that does not tell: it is not up.
        state: state(row).unwrap_or(u32::MAX),
    }
}

/// None for a resource that does not tell its machine.
fn machine(row: &Row) -> Option<ClusterMachine> {
    let id = row.object("PrivateProperties")?.text("VmID");
    (!id.is_empty()).then(|| ClusterMachine {
        id: id.to_ascii_uppercase(),
        resource: row.text("Name").to_owned(),
        node: row.text("OwnerNode").to_owned(),
        state: state(row).unwrap_or(u32::MAX),
    })
}

fn state(row: &Row) -> Option<u32> {
    row.get("State").and_then(CimValue::as_u64)?.try_into().ok()
}
