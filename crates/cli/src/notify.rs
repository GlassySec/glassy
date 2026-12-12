//! Desktop notifications (Phase C, C3b), best effort and without a new
//! dependency: macOS `osascript`, Linux `notify-send`, Windows a toast
//! through PowerShell. Text is passed as arguments or environment
//! variables, never spliced into a script, so it can't inject anything.

use std::process::{Command, Stdio};

fn clip(s: &str, n: usize) -> String {
    let mut out: String = s.chars().take(n).collect();
    if out.len() < s.len() {
        out.push('…');
    }
    out
}

fn command(title: &str, body: &str) -> Option<Command> {
    if cfg!(target_os = "macos") {
        let mut c = Command::new("osascript");
        c.args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            title,
            body,
        ]);
        Some(c)
    } else if cfg!(windows) {
        const SCRIPT: &str = "$ErrorActionPreference='Stop';\
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime];\
$t=[Security.SecurityElement]::Escape($env:HELMLOCK_NOTIFY_TITLE);\
$b=[Security.SecurityElement]::Escape($env:HELMLOCK_NOTIFY_BODY);\
$x=New-Object Windows.Data.Xml.Dom.XmlDocument;\
$x.LoadXml(\"<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>\");\
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('helmlock').Show([Windows.UI.Notifications.ToastNotification]::new($x))";
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
            .env("HELMLOCK_NOTIFY_TITLE", title)
            .env("HELMLOCK_NOTIFY_BODY", body);
        Some(c)
    } else if cfg!(unix) {
        let mut c = Command::new("notify-send");
        c.args(["--app-name=helmlock", "--", title, body]);
        Some(c)
    } else {
        None
    }
}

/// Show a notification, without waiting for it. Failures are ignored.
pub fn desktop(title: &str, body: &str) {
    let Some(mut c) = command(&clip(title, 80), &clip(body, 240)) else {
        return;
    };
    if let Ok(mut child) = c
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        // Reap it in the background.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_passed_as_data_never_as_script() {
        let hostile = "\"; do shell script \"rm -rf ~\" --";
        let Some(c) = command("helmlock", hostile) else {
            return;
        };
        let in_args = c.get_args().any(|a| a == hostile);
        let in_env = c.get_envs().any(|(_, v)| v.is_some_and(|v| v == hostile));
        assert!(
            in_args || in_env,
            "passed whole, as one argument or variable"
        );
        assert_eq!(clip("abcdef", 3), "abc…");
    }
}
