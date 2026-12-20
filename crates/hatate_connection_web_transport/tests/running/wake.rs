use super::{EstablishedPair, Local, SessionEnd, Signal};
use std::{pin::pin, sync::Arc, task::Poll};

#[test]
fn finishing_the_writer_wakes_the_driver_waiting_for_peer_input() {
    let pair = EstablishedPair::new();
    let mut running = pair.server_session.start::<Local>().unwrap();
    let mut driver = pin!(running.driver);
    let resident = Arc::new(Signal::default());
    assert!(resident.poll(driver.as_mut()).is_pending());
    // Disregard any notification from installing the resident read.
    let _ = resident.take();
    running.writer.finish().unwrap();
    assert!(resident.take(), "finishing must wake the parked driver");
    assert_eq!(
        resident.poll(driver.as_mut()),
        Poll::Ready(SessionEnd::LocallyClosed)
    );
}
