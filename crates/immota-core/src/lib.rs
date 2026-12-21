pub mod db;
pub mod os;

use async_trait::async_trait;
use tokio::sync::watch;

#[derive(Clone, Debug)]
pub struct ModuleMeta {
    pub id: &'static str,
    pub direction: &'static str,
    pub summary: &'static str,
}

#[async_trait]
pub trait SecurityModule: Send + Sync {
    fn meta(&self) -> ModuleMeta;
    async fn run(&self, reload_rx: watch::Receiver<u64>);
}
