using System;

namespace SouthTray
{
    // The OpenVPN community client (2.7) connects to NordVPN's OpenVPN servers with the "service credentials" of the
    // Nord account. How it is run, without administrator rights:
    //   - openvpn.exe is started by OpenVPN's Interactive Service (pipe \\.\pipe\openvpn\service), which runs it as this
    //     user and sets routes and DNS for it - and removes them again when openvpn.exe ends, however it ends. A config
    //     outside OpenVPN's own config folder is allowed for members of Administrators or "OpenVPN Administrators".
    //   - SouthTray talks to it through its management interface (127.0.0.1, a random port and password): state,
    //     username/password (never written to a file), stop.
    //   - openvpn.exe keeps running when SouthTray ends; SouthTray finds it again through openvpn\session.dat.
    // Safety: unlike the NordVPN app, OpenVPN blocks nothing. No persist-tun: while it reconnects, the routes are gone
    // and traffic goes out directly, so a dead server never leaves the PC offline.
    // Installed without OpenVPN's own DCO driver (NordVPN uses the same driver, ovpn-dco, and must keep its version);
    // openvpn runs with --disable-dco on the TAP-Windows6 adapter instead.
    sealed class OpenVpnServer { public string Name = "", Host = "", Ip = ""; public int Load; }
}
