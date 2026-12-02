# LIVE SETTINGS & CO-OP SYNC

Setting changes apply while you play; in co-op the guest uses the host's settings.

Game versions: retail 1.04 and Ubisoft Connect. On any other version it changes nothing (see its log).

## Install

In [SCC Mod Manager](https://github.com/sccmods/modmanager), press **+** and pick **LIVE SETTINGS & CO-OP SYNC**.

Both players need the current Sync release and the same game build. By default the guest inherits the host's shared gameplay settings; key bindings, solo settings and client effects remain personal. Overrides live in `scripts/.sync` and do not replace your original INIs.

The lobby checks the complete gameplay mod inventory, full SHA-256 binary hashes, gameplay loose files, and the settings actually running. Missing/extra mods, different versions, invalid settings, failed reloads and pending restart-only changes prevent compatibility acknowledgement. The manager's co-op panel explains what to install, update or restart. When inheritance is disabled, both setups must match manually.

Settings are negotiated in the joined lobby, before the game's blocking level load. Once the game marks the level networked, its unicast game UDP sends are held until compatibility is confirmed. Discovery and the separate sync UDP port remain available. Both players should open their manager to see failures; the plugin does not add an in-game error dialog. A missing Sync plugin can only be caught by the other player's checks or the manager's host/join preflight; an unmanaged game without Sync cannot protect itself. Files or executable code are never downloaded from a peer.

Leaving restores your live settings and clears saved host overrides. Startup-only values can require another restart to restore; the manager reports this. After the first verified match, the agreed settings remain fixed through a return to the same lobby and another map. A brief loss of sync HELLO packets does not stop gameplay. Departed peers expire with their game traffic; sync messages alone cannot keep an old lobby connected.

Validation: native offline tests cover inheritance, missing/extra binaries, version/build/protocol mismatches, malformed manifests, reload failures, peer expiration and the UDP send decision. A desktop and Windows Sandbox running the Ubisoft Connect 2015 game passed lobby negotiation, mission loading, movement on both players, leaving and reconnecting without restarting either game. Reloading after reconnect and recovery from an abrupt host exit also passed; a guest missing Desync Fix reported the missing mod and refused compatibility. This does not establish compatibility across different hardware or game releases; full missions and WAN play remain untested. These checks are compatibility checks, not authentication of a trusted player.

## Notes

- [coop-settings-sync](https://github.com/sccmods/notes/blob/main/coop-settings-sync.md)

## Build

Clone [sccmods/modmanager](https://github.com/sccmods/modmanager), run `clone.bat` (puts this repo in
`mods\Sync\`), then `build.bat Sync`. Needs Visual Studio 2022+ with the x86 C++ tools.
