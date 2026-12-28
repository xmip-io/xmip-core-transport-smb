//! A session kept between two sends: whether it may be used again.

use transport::pool::{Pooled, alive};

use super::Client;

impl Pooled for Client {
    /// While the server has not closed the connection. Every file a send
    /// opens is closed before the session is kept, so none is held open
    /// for the next.
    fn usable(&mut self) -> bool {
        alive(&self.writer)
    }
}
