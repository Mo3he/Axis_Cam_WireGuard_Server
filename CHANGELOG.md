# Changelog

## 0.1.2 - 2026-12-22

- Changes to the app; still upstream v0.0.0-20261024220952-b3bc704ef0ee.
- **Security:** update `golang.org/x/net` to 0.65.0 and build with Go 1.27.5, against
  requests that keep the processor busy (GO-2026-7051, GO-2026-7052).
- **Security:** another website could change the app's settings through the
  browser of somebody who was logged in to the camera. Changes now need the
  header `X-WireGuard-Server-Action`, which other websites can't send. Scripts that change
  settings through `api/` must send it too, with any value.
  The camera's own API can still be misused this way, which Axis
  [can't change](https://www.axis.com/files/faq/Advisory_Cross-Site_Request_Forgery.pdf):
  don't open other websites while logged in as an administrator.
- A setting changed through the camera's own API (`param.cgi`) in the moment the
  app starts is now used about 5 seconds later. Before, the app could miss it
  and work with the old value until its next restart.
- New look for the app's page, like Event Engine and the camera's own pages: a
  menu on the left (Connection, Peers, Settings, Log), the state of the server
  always at the top, and a layout for phones. A server that is not turned on yet
  opens on Settings. All settings and functions are the same.
- The page tells when there is a newer version, with a link to it, and has a
  *Check for updates* button. The browser asks GitHub at most once a day.
- The menu can be reduced to its icons, with the button at the left of the header.
- When the app does not answer, settings (also a private key) go to the camera's own API
  in the body of the request, not in the address, so they can't end up in logs.
- Asked to stop while it was still starting, as right after an update, the app
  could miss that and stop only after up to 90 seconds. It now stops at once.
- With a port that the server can't use (in use by another app, or below 1024), the page could now and
  then say that the server runs, while it listened on some other port and no client could connect.
  It now always shows the error.
- After an update, the browser fetches the page's new style and script files by itself.
  Before, it could go on using the old ones, and the page looked wrong until a forced refresh.

## 0.1.1 - 2026-11-29

- Settings can no longer hold a line break, whoever set it (settings page,
  API or `param.cgi`): the app removes it within 30 s. AXIS OS cannot read a
  line break back from a setting, so the next install or upgrade failed,
  AXIS OS removed the app, and installing it again could fail the same way.
- Update to upstream v0.0.0-20261024220952-b3bc704ef0ee.
- Enforce the documented limit of 100 peers. Further peers are not added and
  are listed under peer errors, like other invalid peer entries. Before, any
  number was served.
- README: note that NetBird also uses UDP 51820 by default.
- The package now ships `THIRD_PARTY_LICENSES.txt` with the license of every
  Go module compiled into the binary (wireguard-go, gVisor and their
  dependencies), generated at build time.

## 0.1.0

- Initial release: WireGuard server running in userspace (wireguard-go and
  gVisor), with camera access, optional LAN gateway and peer-to-peer access,
  peer management with in-browser key generation and client config download,
  and a live peer status view.
