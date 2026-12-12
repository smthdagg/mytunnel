pub mod fec;
pub const MAX: usize = 2048;
#[derive(Clone, Copy)]
pub enum Mode {
    Raw,
    Client,
    Server,
}

pub mod paths;
pub mod recovery;
pub mod v1;
