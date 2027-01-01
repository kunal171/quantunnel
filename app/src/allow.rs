//! Letting the person who is using the application use the daemon.
//!
//! The daemon admits members of the `quantunnel` group. Adding someone to
//! a group takes an administrator, so the application asks the desktop for
//! one: `pkexec` shows the system's own password window and, if the person
//! is allowed to administer the computer, runs one fixed command.

use nix::unistd::{Uid, User};
use std::io;
use std::process::Command;

/// The group the packaged daemon admits.
pub const GROUP: &str = "quantunnel";

/// Whether `name` is a user name as `useradd` would accept it. Anything
/// else is never handed to a command.
pub fn is_user_name(name: &str) -> bool {
    if name.len() > 32 {
        return false;
    }
    let name = name.strip_suffix('$').unwrap_or(name);
    let mut characters = name.chars();

    matches!(characters.next(), Some('a'..='z' | '_'))
        && characters.all(|character| matches!(character, 'a'..='z' | '0'..='9' | '_' | '-'))
}

/// Resolve the real UID through the system account database.
pub fn user_name() -> Option<String> {
    let name = User::from_uid(Uid::current()).ok()??.name;
    is_user_name(&name).then_some(name)
}

fn authorization_command(user: &str) -> Result<Command, String> {
    if user_name().as_deref() != Some(user) {
        return Err("Could not confirm your account. Nothing was changed.".to_owned());
    }
    let mut command = Command::new("/usr/bin/pkexec");
    command.args(["/usr/sbin/usermod", "-aG", GROUP, user]);
    Ok(command)
}

/// The command that lets `user` use the daemon, for showing to a person.
pub fn command_line(user: Option<&str>) -> String {
    format!(
        "sudo usermod -aG {GROUP} {}",
        user.unwrap_or("\"$(/usr/bin/id -run)\"")
    )
}

/// Asks the desktop to add `user` to the group, and waits for the person
/// to answer its password window.
///
/// # Errors
///
/// Says, in words for the person, why the user was not added: the desktop
/// has no `pkexec`, the window was dismissed, or the command failed.
pub fn allow(user: &str) -> Result<(), String> {
    let status = authorization_command(user)?.status();

    match status {
        Ok(status) if status.success() => Ok(()),
        // pkexec's own codes: 126 is a dismissed window, 127 a refusal or an execution failure.
        Ok(status) if status.code() == Some(126) => {
            Err("The password window was closed, so nothing was changed.".to_owned())
        }
        Ok(status) if status.code() == Some(127) => Err(
            "Authorization failed or the system could not run usermod. Check your group membership."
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
    use super::{authorization_command, command_line, is_user_name, user_name};

    #[test]
    fn the_account_matches_the_real_uid() {
        let expected = nix::unistd::User::from_uid(nix::unistd::Uid::current())
            .unwrap()
            .map(|user| user.name)
            .filter(|name| is_user_name(name));
        assert_eq!(user_name(), expected);
    }

    #[test]
    fn authorization_checks_the_account_before_running_fixed_programs() {
        let Some(name) = user_name() else {
            assert!(authorization_command("alice").is_err());
            return;
        };
        let other = if name == "alice" { "bob" } else { "alice" };
        assert!(authorization_command(other).is_err());
        let command = authorization_command(&name).unwrap();
        assert_eq!(command.get_program(), "/usr/bin/pkexec");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["/usr/sbin/usermod", "-aG", "quantunnel", &name]
        );
    }

    #[test]
    fn the_machine_suffix_counts_towards_the_limit() {
        assert!(is_user_name(&format!("{}$", "a".repeat(31))));
        assert!(!is_user_name(&format!("{}$", "a".repeat(32))));
    }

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
        assert_eq!(
            command_line(None),
            "sudo usermod -aG quantunnel \"$(/usr/bin/id -run)\""
        );
    }
}
