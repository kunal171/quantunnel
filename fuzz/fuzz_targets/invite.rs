#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use quantunnel::invite::{Enrollment, Invite};

fuzz_target!(|bytes: &[u8]| {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let directory = Path::new("test-config");
    if let Ok(invite) = Invite::from_text(text) {
        let again = Invite::from_text(&invite.to_text()).unwrap();
        assert_eq!(
            again.client_config(directory),
            invite.client_config(directory)
        );
        assert_eq!(again.identity.public(), invite.identity.public());
    }
    if let Ok(enrollment) = Enrollment::from_text(text) {
        let again = Enrollment::from_text(&enrollment.to_text()).unwrap();
        assert_eq!(
            again.client_config(directory),
            enrollment.client_config(directory)
        );
        assert_eq!(again.identity, enrollment.identity);
    }
});
