# The desktop application

A window for connecting and disconnecting: no terminal, no `sudo`.

<img src="../images/app-connected.png" alt="The Quantunnel window, connected to a network called office" width="380">

## Install

On Ubuntu 22.04 or later, Debian 12 or later, and their relatives, download the `.deb` for your
processor from the [releases page](https://github.com/kunal171/quantunnel/releases) (`amd64`
for Intel and AMD, `arm64` for Arm) and open it, or:

```bash
sudo apt install ./quantunnel_*_"$(dpkg --print-architecture)".deb
```

Then open **Quantunnel** from your applications. On other distributions, use
[the installer in the archive](install.md).

Either way the programs are installed, [the background service](daemon.md) is started, and you
are allowed to use it. If the package was installed for you by someone else, or through a
software centre, the window says **You are not allowed to use Quantunnel yet** the first time:
click **Allow me to use Quantunnel…** and enter an administrator's password, once.

<img src="../images/app-not-allowed.png" alt="The window offering to allow the person to use Quantunnel" width="380">

## Join a network

Whoever runs the network sends you an invite file, such as `laptop.invite`.

1. Click **Choose an invite file…** and pick it, or drag the file onto the window.
2. The network appears in the list.
3. Delete the invite file. It contains your device's private key, and you do not need it again.

<img src="../images/app-empty.png" alt="The window before any network has been joined" width="380">

## Connect

Click **Connect** beside a network. The top line shows where things are:

| It says | Meaning |
|---|---|
| **Connecting to office…** | Waiting for the network's server to answer. It keeps trying until you click **Cancel**. |
| **Connected to office** | Working. The line below shows how much has been sent and received. |
| **Reconnecting to office…** | The connection was lost, for example because you changed Wi-Fi, or it stopped and is being started again. It comes back by itself; the line below says what happened. |
| **Not connected** | Nothing is running. |

Click **Disconnect** to stop. One network can be connected at a time.

**Closing the window does not disconnect, and neither does restarting the computer.** The
background service keeps the connection and makes it again after a reboot, before anyone logs
in. If the connection stops for any other reason, the service starts it again for as long as
it takes. It ends when you click **Disconnect**.

A network marked *all traffic* sends everything through it while connected. One marked
*kill switch* also blocks all traffic while it is connecting or reconnecting, so nothing leaves
unprotected in between. See [Full tunnel, DNS, and the kill switch](full-tunnel.md).

## The icon in the panel

An icon in the desktop's panel shows the state without the window being open. It appears when
you log in, and whenever the window is opened.

| The arches are | Meaning |
|---|---|
| Green | Connected. |
| Amber | Connecting or reconnecting. |
| Grey | Not connected. |
| Red | Something needs you: the service is not running, you are not allowed to use it yet, or a network could not be connected. Open the window for the reason. |

Its menu says the same in words, and has a line for each network: **Connect to office**,
**Disconnect from office**, or **Stop connecting to office**. **Open Quantunnel** opens the
window, as does a click on the icon itself; if the window is already open it comes to the
front.

**Hide this icon** takes the icon away until the window is next opened or you next log in. It
does not disconnect anything.

Panels show such icons on KDE Plasma, Xfce, Cinnamon, MATE, LXQt and Budgie, and on Ubuntu's
GNOME. GNOME as other distributions ship it has no place for them until the
[AppIndicator extension](https://extensions.gnome.org/extension/615/appindicator-support/) is
installed; without it everything else works as before.

To never start the icon at login, for everyone on the computer, delete
`/etc/xdg/autostart/quantunnel-tray.desktop`. For yourself only, copy that file to
`~/.config/autostart/` and add the line `Hidden=true`.

## Remove a network

Click **Remove…** under a disconnected network, then **Yes, remove**. Its keys are deleted from
this computer. To join it again you need a new invite.

## When something is wrong

<img src="../images/app-no-daemon.png" alt="The window explaining that the background service is not running" width="380">

| The window says | What to do |
|---|---|
| **The Quantunnel service is not running** | Run the command it shows. The window carries on by itself once the service is up. |
| **You are not allowed to use Quantunnel yet** | Click **Allow me to use Quantunnel…**, or run the command it shows. It takes effect at once. |
| **Could not connect: …** under a network | The reason is shown. Click **Connect** to try again. |
| **Connecting…** for a long time | The server is unreachable: check your internet connection, and ask whoever runs the network whether the server is up. |

The application has the same view as `quantunnel net list` and `quantunnel net status`, and the
two can be used side by side.

## Starting it differently

```bash
quantunnel-app                         # the window, for the installed service
quantunnel-app --socket /path/to.sock  # a daemon listening somewhere else
quantunnel-app --tray                  # only the icon in the panel
```
