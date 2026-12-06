//! Letting the person who is using the application use the daemon.
//!
//! The daemon admits members of the `quantunnel` group. Adding someone to
//! a group takes an administrator, so the application asks the desktop for
//! one: `pkexec` shows the system's own password window and, if the person
//! is allowed to administer the computer, runs one fixed command.

use std::io;
use std::process::Command;

/// The group the packaged daemon admits.
pub const GROUP: &str = "quantunnel";

/// Whether `name` is a user name as `useradd` would accept it. Anything
/// else is never handed to a command.
pub fn is_user_name(name: &str) -> bool {
    let name = name.strip_suffix('$').unwrap_or(name);
    let mut characters = name.chars();

    matches!(characters.next(), Some('a'..='z' | '_'))
        && name.len() <= 32
        && characters.all(|character| matches!(character, 'a'..='z' | '0'..='9' | '_' | '-'))
}

/// The name of the user running the application, if the environment gives
/// one that is safe to pass on.
pub fn user_name() -> Option<String> {
    let name = std::env::var("USER").ok()?;

    is_user_name(&name).then_some(name)
}

/// The command that lets `user` use the daemon, for showing to a person.
pub fn command_line(user: Option<&str>) -> String {
    format!("sudo usermod -aG {GROUP} {}", user.unwrap_or("\"$USER\""))
}

/// Asks the desktop to add `user` to the group, and waits for the person
/// to answer its password window.
///
/// # Errors
///
/// Says, in words for the person, why the user was not added: the desktop
/// has no `pkexec`, the window was dismissed, or the command failed.
pub fn allow(user: &str) -> Result<(), String> {
    if !is_user_name(user) {
        return Err(format!("{user:?} is not a user name"));
    }

    // Arguments, never a shell: the name is one argument whatever it holds.
    let status = Command::new("pkexec")
        .args(["usermod", "-aG", GROUP, user])
        .status();

    match status {
        Ok(status) if status.success() => Ok(()),
        // pkexec's own codes: 126 is a dismissed window, 127 a refusal.
        Ok(status) if status.code() == Some(126) => {
            Err("The password window was closed, so nothing was changed.".to_owned())
        }
        Ok(status) if status.code() == Some(127) => Err(
            "This computer did not accept that you may administer it, so nothing was changed."
                .to_owned(),
        ),
        Ok(status) => Err(format!(
            "Adding you to the {GROUP} group failed ({status})."
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(
            "This desktop cannot ask for an administrator's password. Use the command below \
             in a terminal instead."
                .to_owned(),
        ),
        Err(error) => Err(format!(
            "Could not ask for an administrator's password: {error}."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{command_line, is_user_name};

    #[test]
    fn only_a_plain_user_name_is_ever_passed_to_a_command() {
        for good in ["alice", "_svc", "a", "build-01", "machine$", "user_name"] {
            assert!(is_user_name(good), "{good}");
        }

        for bad in [
            "",
            "$",
            "Alice",
            "1user",
            "-rf",
            "a b",
            "a;reboot",
            "root,evil",
            "../etc",
            "a\nb",
            "名前",
            "a".repeat(33).as_str(),
        ] {
            assert!(!is_user_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_command_shown_names_the_person_when_known() {
        assert_eq!(
            command_line(Some("alice")),
            "sudo usermod -aG quantunnel alice"
        );
        assert_eq!(command_line(None), "sudo usermod -aG quantunnel \"$USER\"");
    }
}
