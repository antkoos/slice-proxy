# slice desktop GUI

Tauri v2 + SvelteKit desktop client for slice. It embeds the `slice-proxy`
Rust crate, edits client TOML profiles, and connects / disconnects the local
proxy in-process. The app is client-only: it never generates or runs a server
profile, and a server-mode file in the servers folder is listed with a clear
error instead of being editable.

## Requirements (Linux)

- Rust toolchain (`cargo`, `rustc`)
- Bun (`bun`)
- Tauri v2 system deps: `webkit2gtk-4.1`, `gtk3`, `libsoup3`, `pkg-config`
  (already present on this machine)

## Run

```sh
cd gui
bun install
bun run tauri dev
```

## Storage

- Each server is its own slice client TOML file in
  `~/.config/slice/servers/<name>.toml` (`$XDG_CONFIG_HOME` is respected). The
  file stem is the server name. Files are written atomically with mode `0600`.
- GUI-only settings live in `~/.config/slice/gui.json`: theme `accent` and
  `background` colors, global `listen` address, `ping_domain`, and the
  `selected_server`. Unknown fields never enter server files, because the core
  config parser rejects them.
- The legacy single-server `~/.config/slice/config.toml` is left untouched.
  Change `listen` in Settings and it is synced into every valid server file.

## Screens

- **Main:** plain `slice` wordmark, Settings cog, a circular accent power
  button (connects/disconnects the selected server), and the server list. Each
  row shows name, username, the last ping result (`<n> ms` or `n/a`) and a
  button to open that server's config. The list header has update-from-disk,
  ping-all (DNS query through each server's tunnel) and add-server buttons.
- **Server config:** Name, server address, decoy SNI, username, masked Secret
  with show/hide, and UDP mode ("UDP + DNS/53" vs "DNS/53 only"). Edits
  auto-save after a short pause when valid; invalid input keeps the last valid
  file and shows an inline error.
- **Settings:** Pad inner traffic toggle, per-server padding and routing
  (full rule fields: sites, protocol, ports, addresses, default outbound),
  inline SOCKS5 outbound creation/editing inside the outbound selector, and
  "Import from…" to copy another server's default outbound and rules (merging
  referenced SOCKS5 outbounds; inline confirm before replacing existing rules).
  Every rule must match at least one site, address, or port; an empty rule is
  rejected instead of becoming a catch-all.
  Also theme accent/background colors, global listen address, and the ping
  query domain.

Ping starts an ephemeral in-process slice client on a free loopback port,
routes the configured domain through the selected server's tunnel (forced
default `proxy`), sends a DNS-over-TCP A query to `1.1.1.1:53`, and reports the
round-trip in milliseconds or `n/a`.

## Build

```sh
cd gui
bun run tauri build
```

Artifacts land in `gui/src-tauri/target/release/bundle/`.

## Checks

```sh
cd gui && bun run check
cd gui/src-tauri && cargo test
```

## Android

Deferred. The frontend is responsive and all backend calls go through the
Rust command layer, but Android needs SDK/NDK setup, an OpenSSL PSK build per
ABI, and a Kotlin `VpnService` foreground-service bridge. See the repo notes.