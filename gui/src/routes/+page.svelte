<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { onMount } from "svelte";
  import { applyTheme } from "../lib/theme";

  type OutboundDto = { name: string; type: string; server: string };
  type RouteDto = {
    outbound: string;
    protocol: string;
    domains: string[];
    ips: string[];
    ports: string[];
  };
  type AppConfig = {
    name: string;
    server: string;
    user: string;
    psk: string;
    decoy_sni: string;
    udp: boolean;
    padding: boolean;
    default_outbound: string;
    outbounds: OutboundDto[];
    routes: RouteDto[];
  };
  type ServerEntry = {
    name: string;
    path: string;
    config: AppConfig;
    error: string | null;
  };
  type GuiSettings = {
    accent: string;
    background: string;
    listen: string;
    ping_domain: string;
    selected_server: string | null;
  };
  type RuntimeStatus = {
    running: boolean;
    mode: string | null;
    listen: string | null;
    started_at: number | null;
    error: string | null;
    logs: string[];
  };
  type UiRoute = {
    outbound: string;
    protocol: string;
    domains: string;
    ips: string;
    ports: string;
  };
  type UiOutbound = { name: string; server: string };
  type UiServer = {
    name: string;
    server: string;
    user: string;
    psk: string;
    decoy_sni: string;
    udp: boolean;
    padding: boolean;
    default_outbound: string;
    outbounds: UiOutbound[];
    routes: UiRoute[];
  };
  type UiEntry = { name: string; path: string; config: UiServer; error: string | null };
  type SaveState = "saved" | "pending" | "saving" | "invalid";
  type View = "main" | "server" | "settings";
  type EditState = { originalName: string | null; entry: UiEntry; error: string | null };
  type OutboundAssign = { kind: "default" } | { kind: "rule"; index: number } | null;
  type OutboundEditorState = {
    open: boolean;
    original: string | null;
    name: string;
    server: string;
    error: string | null;
    assign: OutboundAssign;
  };

  const BUILTINS = ["proxy", "direct", "block"];

  function splitList(text: string): string[] {
    return text
      .split(/[\s,]+/)
      .map((part) => part.trim())
      .filter(Boolean);
  }

  function clone<T>(value: T): T {
    return JSON.parse(JSON.stringify(value)) as T;
  }

  function blankUiServer(): UiServer {
    return {
      name: "",
      server: "",
      user: "",
      psk: "",
      decoy_sni: "www.cloudflare.com",
      udp: true,
      padding: true,
      default_outbound: "proxy",
      outbounds: [],
      routes: [],
    };
  }

  function blankEdit(): EditState {
    return {
      originalName: null,
      entry: { name: "", path: "", config: blankUiServer(), error: null },
      error: null,
    };
  }

  function uiFromConfig(cfg: AppConfig, name: string): UiServer {
    return {
      name,
      server: cfg.server ?? "",
      user: cfg.user ?? "",
      psk: cfg.psk ?? "",
      decoy_sni: cfg.decoy_sni ?? "",
      udp: cfg.udp,
      padding: cfg.padding,
      default_outbound: cfg.default_outbound || "proxy",
      outbounds: (cfg.outbounds ?? []).map((o) => ({ name: o.name, server: o.server })),
      routes: (cfg.routes ?? []).map((r) => ({
        outbound: r.outbound || "proxy",
        protocol: r.protocol || "both",
        domains: (r.domains ?? []).join(", "),
        ips: (r.ips ?? []).join(", "),
        ports: (r.ports ?? []).join(", "),
      })),
    };
  }

  function entryFromBackend(entry: ServerEntry): UiEntry {
    return {
      name: entry.name,
      path: entry.path,
      config: uiFromConfig(entry.config, entry.name),
      error: entry.error,
    };
  }

  function configFromUi(cfg: UiServer, name: string): AppConfig {
    return {
      name,
      server: cfg.server.trim(),
      user: cfg.user.trim(),
      psk: cfg.psk.trim(),
      decoy_sni: cfg.decoy_sni.trim(),
      udp: cfg.udp,
      padding: cfg.padding,
      default_outbound: cfg.default_outbound,
      outbounds: cfg.outbounds.map((o) => ({
        name: o.name.trim(),
        type: "socks5",
        server: o.server.trim(),
      })),
      routes: cfg.routes.map((r) => ({
        outbound: r.outbound,
        protocol: r.protocol,
        domains: splitList(r.domains),
        ips: splitList(r.ips),
        ports: splitList(r.ports),
      })),
    };
  }

  function errorText(err: unknown): string {
    if (typeof err === "string") return err;
    if (err instanceof Error) return err.message;
    return String(err);
  }

  function describeError(raw: string): string {
    const msg = raw.trim();
    const lower = msg.toLowerCase();
    if (lower.includes("server profile")) {
      return "This file is for a server. The app only connects as a client.";
    }
    if (lower.includes("add the user's psk") || lower.includes("requires 'psk'")) {
      return "Add this user's PSK.";
    }
    if (
      lower.includes("psk must be hex") ||
      lower.includes("psk must decode to 32 bytes")
    ) {
      return "The PSK must be 64 hex characters.";
    }
    if (lower.includes("client mode requires 'server'")) return "Add the server address.";
    if (lower.includes("client mode requires 'user'")) return "Add a username.";
    if (lower.includes("non-empty 'listen'")) return "Add a listen address.";
    if (lower.includes("is not a valid domain name")) {
      return "Enter a valid domain name (for example example.com).";
    }
    if (lower.includes("invalid port")) {
      return "Ports must be numbers or ranges (for example 443 or 8000-8100).";
    }
    if (lower.includes("invalid domain pattern")) {
      return "Check the sites list (for example example.com or *.lan).";
    }
    if (lower.includes("invalid ip network") || lower.includes("invalid ip address")) {
      return "Addresses must be IPs or CIDR ranges (for example 10.0.0.0/8).";
    }
    if (lower.startsWith("rule ")) return "R" + msg.slice(1);
    if (lower.includes("route ")) {
      return msg.replace(/^route (\d+):/i, "Rule $1:").replace("unknown outbound", "uses an unknown outbound");
    }
    return msg;
  }

  function saveLabel(state: SaveState): string {
    if (state === "pending" || state === "saving") return "Saving…";
    if (state === "invalid") return "Not saved";
    return "Saved";
  }

  // ---------- state ----------

  let view = $state<View>("main");
  let booted = $state(false);
  let servers = $state<UiEntry[]>([]);
  let settings = $state<GuiSettings>({
    accent: "#5eead4",
    background: "#090d12",
    listen: "127.0.0.1:1080",
    ping_domain: "example.com",
    selected_server: null,
  });
  let rt = $state<RuntimeStatus | null>(null);
  let runtimeBusy = $state(false);
  let mainError = $state<string | null>(null);
  let connected = $state<{ name: string; snap: string } | null>(null);
  let pingResults = $state<Record<string, string>>({});
  let pingBusy = $state(false);

  // Server config screen
  let edit = $state<EditState>(blankEdit());
  let editError = $state<string | null>(null);
  let editSaveState = $state<SaveState>("saved");
  let showSecret = $state(false);
  let editTimer: ReturnType<typeof setTimeout> | null = null;
  let editSeq = 0;

  // Settings screen
  let settingsState = $state<SaveState>("saved");
  let settingsError = $state<string | null>(null);
  let settingsTimer: ReturnType<typeof setTimeout> | null = null;
  let settingsSeq = 0;

  let routingName = $state<string | null>(null);
  let routingState = $state<SaveState>("saved");
  let routingError = $state<string | null>(null);
  let routingTimer: ReturnType<typeof setTimeout> | null = null;
  let routingPending: UiEntry | null = null;
  let routingSeq = 0;
  let outboundEditor = $state<OutboundEditorState>({
    open: false,
    original: null,
    name: "",
    server: "",
    error: null,
    assign: null,
  });
  let importSelection = $state("");
  let importConfirm = $state<{ from: string } | null>(null);

  // ---------- derived ----------

  let sortedServers = $derived(
    [...servers].sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase())),
  );
  let selectedEntry = $derived(servers.find((s) => s.name === settings.selected_server) ?? null);
  let routingEntry = $derived(
    servers.find((s) => s.name === routingName) ??
      servers.find((s) => s.name === settings.selected_server) ??
      servers[0] ??
      null,
  );
  let otherServers = $derived(
    sortedServers.filter((s) => s.name !== routingEntry?.name && !s.error),
  );
  let running = $derived(Boolean(rt?.running));
  let switchHint = $derived(
    running && connected && selectedEntry && selectedEntry.name !== connected.name
      ? `Connected to ${connected.name}. Disconnect to switch.`
      : null,
  );
  let settingsChanged = $derived.by(() => {
    if (!running || !connected || !selectedEntry) return false;
    if (connected.name !== selectedEntry.name) return false;
    const snap = JSON.stringify({ config: selectedEntry.config, listen: settings.listen });
    return snap !== connected.snap;
  });

  $effect(() => {
    applyTheme(settings.accent, settings.background);
  });

  // ---------- server list / main ----------

  async function reloadServers(pickFirstIfMissing: boolean) {
    const list = await invoke<ServerEntry[]>("list_servers");
    servers = list.map(entryFromBackend);
    if (
      pickFirstIfMissing &&
      (!settings.selected_server || !servers.some((s) => s.name === settings.selected_server))
    ) {
      settings.selected_server = servers[0]?.name ?? null;
    }
  }

  function selectServer(name: string) {
    if (settings.selected_server === name) return;
    settings.selected_server = name;
    scheduleSettingsSave(120);
  }

  async function updateFromDisk() {
    mainError = null;
    try {
      await reloadServers(true);
      pingResults = {};
      scheduleSettingsSave(150);
    } catch (err) {
      mainError = describeError(errorText(err));
    }
  }

  async function pingAll() {
    if (pingBusy || servers.length === 0) return;
    pingBusy = true;
    const names = servers.map((s) => s.name);
    const next: Record<string, string> = {};
    for (const name of names) next[name] = "…";
    pingResults = next;
    const domain = settings.ping_domain.trim() || "example.com";
    await Promise.all(
      servers.map(async (entry) => {
        if (entry.error) {
          pingResults[entry.name] = "n/a";
          return;
        }
        try {
          const ms = await invoke<number>("ping_server", { name: entry.name, domain });
          pingResults[entry.name] = `${Math.max(0, Math.round(ms))} ms`;
        } catch {
          pingResults[entry.name] = "n/a";
        }
      }),
    );
    pingBusy = false;
  }

  async function refreshRuntime() {
    try {
      const status = await invoke<RuntimeStatus>("runtime_status");
      rt = status;
      if (!status.running && connected && !runtimeBusy) connected = null;
    } catch {
      // Backend not ready yet.
    }
  }

  async function togglePower() {
    if (runtimeBusy) return;
    if (running) {
      runtimeBusy = true;
      try {
        rt = await invoke<RuntimeStatus>("stop_proxy");
        connected = null;
        mainError = null;
      } catch (err) {
        mainError = describeError(errorText(err));
      }
      await refreshRuntime();
      runtimeBusy = false;
      return;
    }
    const entry = selectedEntry;
    if (!entry) {
      mainError = "Add a server first.";
      return;
    }
    if (entry.error) {
      mainError = describeError(entry.error);
      return;
    }
    runtimeBusy = true;
    mainError = null;
    try {
      rt = await invoke<RuntimeStatus>("start_proxy", { path: entry.path });
      connected = {
        name: entry.name,
        snap: JSON.stringify({ config: entry.config, listen: settings.listen }),
      };
    } catch (err) {
      connected = null;
      mainError = describeError(errorText(err));
    }
    await refreshRuntime();
    runtimeBusy = false;
  }

  // ---------- global settings ----------

  function scheduleSettingsSave(delay = 350) {
    if (!booted) return;
    settingsState = "pending";
    if (settingsTimer) clearTimeout(settingsTimer);
    settingsTimer = setTimeout(() => {
      settingsTimer = null;
      void persistSettings();
    }, delay);
  }

  async function persistSettings(): Promise<boolean> {
    const seq = ++settingsSeq;
    settingsState = "saving";
    const body: GuiSettings = {
      accent: settings.accent.trim(),
      background: settings.background.trim(),
      listen: settings.listen.trim(),
      ping_domain: settings.ping_domain.trim(),
      selected_server: settings.selected_server,
    };
    try {
      const saved = await invoke<GuiSettings>("save_settings", { settings: body });
      if (seq !== settingsSeq) return false;
      settings.accent = saved.accent;
      settings.background = saved.background;
      settings.listen = saved.listen;
      settings.ping_domain = saved.ping_domain;
      settings.selected_server = saved.selected_server;
      settingsError = null;
      settingsState = "saved";
      return true;
    } catch (err) {
      if (seq !== settingsSeq) return false;
      settingsError = describeError(errorText(err));
      settingsState = "invalid";
      return false;
    }
  }

  function setColor(field: "accent" | "background", value: string) {
    settings[field] = value;
    scheduleSettingsSave(200);
  }

  // ---------- server config screen ----------

  function openServer(entry: UiEntry) {
    const copy = clone(entry);
    edit = { originalName: entry.name, entry: copy, error: null };
    editError = entry.error;
    editSaveState = entry.error ? "invalid" : "saved";
    showSecret = false;
    view = "server";
  }

  function openNewServer() {
    edit = blankEdit();
    editSaveState = "pending";
    editError = null;
    showSecret = false;
    view = "server";
  }

  function markEditDirty() {
    editSaveState = "pending";
    if (editTimer) clearTimeout(editTimer);
    editTimer = setTimeout(() => {
      editTimer = null;
      void persistEdit();
    }, 450);
  }

  function onUdpModeChange(event: Event) {
    edit.entry.config.udp = (event.currentTarget as HTMLSelectElement).value === "all";
    markEditDirty();
  }

  async function persistEdit(): Promise<boolean> {
    const current = edit;
    const name = current.entry.config.name.trim();
    if (!name) {
      editError = "Give this server a name.";
      editSaveState = "invalid";
      return false;
    }
    const originalName = current.originalName;
    const seq = ++editSeq;
    editSaveState = "saving";
    try {
      const saved = await invoke<ServerEntry>("save_server", {
        name,
        originalName,
        config: configFromUi(current.entry.config, name),
      });
      if (edit !== current) return false;
      edit.originalName = saved.name;
      edit.entry.name = saved.name;
      edit.entry.path = saved.path;
      const canonical = entryFromBackend(saved);
      if (originalName) {
        const index = servers.findIndex((s) => s.name === originalName);
        if (index >= 0) servers[index] = canonical;
        else servers.push(canonical);
        if (settings.selected_server === originalName) {
          settings.selected_server = saved.name;
          scheduleSettingsSave(150);
        }
      } else {
        servers.push(canonical);
        settings.selected_server = saved.name;
        scheduleSettingsSave(150);
      }
      editError = null;
      if (seq === editSeq) editSaveState = "saved";
      return true;
    } catch (err) {
      if (edit !== current) return false;
      editError = describeError(errorText(err));
      if (seq === editSeq) editSaveState = "invalid";
      return false;
    }
  }

  async function backToMain() {
    if (editTimer) {
      clearTimeout(editTimer);
      editTimer = null;
      await persistEdit();
    }
    editError = null;
    view = "main";
  }

  // ---------- settings screen: routing & padding ----------

  function openSettings() {
    routingName =
      settings.selected_server && servers.some((s) => s.name === settings.selected_server)
        ? settings.selected_server
        : (servers[0]?.name ?? null);
    routingError = null;
    routingState = "saved";
    importSelection = "";
    importConfirm = null;
    outboundEditor = { open: false, original: null, name: "", server: "", error: null, assign: null };
    settingsError = null;
    view = "settings";
  }

  function scheduleRoutingSave(entry: UiEntry, delay = 450) {
    routingPending = entry;
    routingState = "pending";
    if (routingTimer) clearTimeout(routingTimer);
    routingTimer = setTimeout(() => {
      routingTimer = null;
      const pending = routingPending;
      routingPending = null;
      if (pending) void persistServerEntry(pending);
    }, delay);
  }

  async function persistServerEntry(entry: UiEntry): Promise<boolean> {
    const seq = ++routingSeq;
    routingState = "saving";
    try {
      const saved = await invoke<ServerEntry>("save_server", {
        name: entry.name,
        originalName: entry.name,
        config: configFromUi(entry.config, entry.name),
      });
      entry.path = saved.path;
      entry.error = null;
      routingError = null;
      if (seq === routingSeq) routingState = "saved";
      return true;
    } catch (err) {
      routingError = describeError(errorText(err));
      if (seq === routingSeq) routingState = "invalid";
      return false;
    }
  }

  function flushRouting(): Promise<boolean> {
    if (routingTimer) {
      clearTimeout(routingTimer);
      routingTimer = null;
    }
    const pending = routingPending;
    routingPending = null;
    if (pending) return persistServerEntry(pending);
    return Promise.resolve(true);
  }

  async function onRoutingContextChange(event: Event) {
    await flushRouting();
    routingName = (event.currentTarget as HTMLSelectElement).value;
    routingError = null;
    routingState = "saved";
    importSelection = "";
    importConfirm = null;
    outboundEditor = { open: false, original: null, name: "", server: "", error: null, assign: null };
  }

  function onPaddingChange(event: Event) {
    const entry = routingEntry;
    if (!entry) return;
    entry.config.padding = (event.currentTarget as HTMLInputElement).checked;
    scheduleRoutingSave(entry);
  }

  function outboundOptions(entry: UiEntry): string[] {
    const names = [...BUILTINS];
    for (const outbound of entry.config.outbounds) {
      const name = outbound.name.trim();
      if (name && !names.includes(name)) names.push(name);
    }
    if (entry.config.default_outbound && !names.includes(entry.config.default_outbound)) {
      names.push(entry.config.default_outbound);
    }
    for (const route of entry.config.routes) {
      if (route.outbound && !names.includes(route.outbound)) names.push(route.outbound);
    }
    return names;
  }

  function outboundLabel(name: string): string {
    if (name === "proxy") return "Proxy";
    if (name === "direct") return "Direct";
    if (name === "block") return "Block";
    return name;
  }

  function isCustomOutbound(entry: UiEntry, name: string): boolean {
    return !BUILTINS.includes(name) && entry.config.outbounds.some((o) => o.name === name);
  }

  function openOutboundEditor(name: string | null, assign: OutboundAssign = null) {
    const entry = routingEntry;
    if (!entry) return;
    if (name) {
      const outbound = entry.config.outbounds.find((o) => o.name === name);
      if (!outbound) return;
      outboundEditor = {
        open: true,
        original: outbound.name,
        name: outbound.name,
        server: outbound.server,
        error: null,
        assign: null,
      };
    } else {
      outboundEditor = { open: true, original: null, name: "", server: "", error: null, assign };
    }
  }

  function cancelOutboundEditor() {
    outboundEditor.open = false;
    outboundEditor.error = null;
    outboundEditor.assign = null;
  }

  function saveOutboundEditor() {
    const entry = routingEntry;
    if (!entry) return;
    const original = outboundEditor.original;
    const name = outboundEditor.name.trim();
    const server = outboundEditor.server.trim();
    if (!name) {
      outboundEditor.error = "Give the outbound a name.";
      return;
    }
    if (BUILTINS.includes(name)) {
      outboundEditor.error = "That name is reserved.";
      return;
    }
    if (!server) {
      outboundEditor.error = "Add the SOCKS5 server as host:port.";
      return;
    }
    if (entry.config.outbounds.some((o) => o.name === name && o.name !== original)) {
      outboundEditor.error = "Another outbound already uses that name.";
      return;
    }
    if (original) {
      const outbound = entry.config.outbounds.find((o) => o.name === original);
      if (!outbound) {
        outboundEditor.open = false;
        return;
      }
      if (original !== name) {
        outbound.name = name;
        if (entry.config.default_outbound === original) entry.config.default_outbound = name;
        for (const route of entry.config.routes) {
          if (route.outbound === original) route.outbound = name;
        }
      }
      outbound.server = server;
    } else {
      entry.config.outbounds.push({ name, server });
      if (outboundEditor.assign?.kind === "default") {
        entry.config.default_outbound = name;
      } else if (outboundEditor.assign?.kind === "rule") {
        const route = entry.config.routes[outboundEditor.assign.index];
        if (route) route.outbound = name;
      }
    }
    outboundEditor.open = false;
    outboundEditor.error = null;
    scheduleRoutingSave(entry);
  }

  function deleteOutboundEditor() {
    const entry = routingEntry;
    if (!entry || !outboundEditor.original) return;
    const name = outboundEditor.original;
    const used =
      entry.config.default_outbound === name ||
      entry.config.routes.some((route) => route.outbound === name);
    if (used) {
      outboundEditor.error = "In use by the default outbound or a rule. Change those first.";
      return;
    }
    entry.config.outbounds = entry.config.outbounds.filter((o) => o.name !== name);
    outboundEditor.open = false;
    outboundEditor.error = null;
    scheduleRoutingSave(entry);
  }

  function onDefaultOutboundChange(event: Event) {
    const entry = routingEntry;
    if (!entry) return;
    const select = event.currentTarget as HTMLSelectElement;
    const value = select.value;
    if (value === "__new__") {
      select.value = entry.config.default_outbound;
      openOutboundEditor(null, { kind: "default" });
      return;
    }
    entry.config.default_outbound = value;
    scheduleRoutingSave(entry);
  }

  function onRuleOutboundChange(index: number, event: Event) {
    const entry = routingEntry;
    if (!entry) return;
    const route = entry.config.routes[index];
    if (!route) return;
    const select = event.currentTarget as HTMLSelectElement;
    const value = select.value;
    if (value === "__new__") {
      select.value = route.outbound;
      openOutboundEditor(null, { kind: "rule", index });
      return;
    }
    route.outbound = value;
    scheduleRoutingSave(entry);
  }

  function onRuleField(index: number, field: "domains" | "ips" | "ports" | "protocol", value: string) {
    const entry = routingEntry;
    if (!entry) return;
    const route = entry.config.routes[index];
    if (!route) return;
    route[field] = value;
    scheduleRoutingSave(entry);
  }

  function addRoutingRule() {
    const entry = routingEntry;
    if (!entry) return;
    entry.config.routes.push({
      outbound: "direct",
      protocol: "both",
      domains: "",
      ips: "",
      ports: "",
    });
    scheduleRoutingSave(entry, 0);
  }

  function removeRoutingRule(index: number) {
    const entry = routingEntry;
    if (!entry) return;
    entry.config.routes.splice(index, 1);
    scheduleRoutingSave(entry, 0);
  }

  function onImportSelect(event: Event) {
    importSelection = (event.currentTarget as HTMLSelectElement).value;
    importConfirm = null;
  }

  function applyImport(target: UiEntry, fromName: string) {
    const source = servers.find((s) => s.name === fromName);
    if (!source || source.name === target.name) return;
    const imported = clone(source.config);
    const refs = new Set<string>();
    if (imported.default_outbound && !BUILTINS.includes(imported.default_outbound)) {
      refs.add(imported.default_outbound);
    }
    for (const route of imported.routes) {
      if (route.outbound && !BUILTINS.includes(route.outbound)) refs.add(route.outbound);
    }
    for (const outbound of imported.outbounds) {
      if (
        refs.has(outbound.name) &&
        !target.config.outbounds.some((o) => o.name === outbound.name)
      ) {
        target.config.outbounds.push({ name: outbound.name, server: outbound.server });
      }
    }
    target.config.default_outbound = imported.default_outbound || "proxy";
    target.config.routes = imported.routes.map((route) => ({
      outbound: route.outbound || "proxy",
      protocol: route.protocol || "both",
      domains: route.domains,
      ips: route.ips,
      ports: route.ports,
    }));
    importSelection = "";
    importConfirm = null;
    scheduleRoutingSave(target);
  }

  function requestImport() {
    const entry = routingEntry;
    if (!entry || !importSelection) return;
    if (entry.config.routes.length > 0) {
      importConfirm = { from: importSelection };
      return;
    }
    applyImport(entry, importSelection);
  }

  function confirmImport() {
    const entry = routingEntry;
    const from = importConfirm?.from;
    importConfirm = null;
    if (entry && from) applyImport(entry, from);
  }

  async function backFromSettings() {
    const settingsOk = await flushSettings();
    if (!settingsOk) return;
    const routingOk = await flushRouting();
    if (!routingOk) return;
    view = "main";
  }

  async function flushSettings(): Promise<boolean> {
    if (settingsTimer) {
      clearTimeout(settingsTimer);
      settingsTimer = null;
      return persistSettings();
    }
    if (settingsState === "pending") return persistSettings();
    return true;
  }

  // ---------- mount ----------

  onMount(() => {
    void (async () => {
      try {
        settings = await invoke<GuiSettings>("load_settings");
        await reloadServers(true);
        booted = true;
        applyTheme(settings.accent, settings.background);
        await refreshRuntime();
        if (settings.selected_server) scheduleSettingsSave(300);
      } catch (err) {
        mainError = describeError(errorText(err));
        booted = true;
      }
    })();
    const poll = setInterval(() => void refreshRuntime(), 900);
    return () => {
      clearInterval(poll);
      if (editTimer) clearTimeout(editTimer);
      if (settingsTimer) clearTimeout(settingsTimer);
      if (routingTimer) clearTimeout(routingTimer);
    };
  });
</script>

<div class="app">
  {#if view === "main"}
    <header class="topbar main-bar">
      <span class="wordmark">slice</span>
      <button class="icon-btn" title="Settings" aria-label="Settings" onclick={openSettings}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1.08-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1.08 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
        </svg>
      </button>
    </header>

    <main class="main-view">
      <section class="power-area">
        <button
          type="button"
          class="power-btn"
          title={running ? "Disconnect" : "Connect"}
          aria-label={running ? "Disconnect" : "Connect"}
          disabled={runtimeBusy}
          onclick={togglePower}
        >
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M18.36 6.64a9 9 0 1 1-12.73 0" />
            <line x1="12" y1="2" x2="12" y2="12" />
          </svg>
        </button>
        <p class="status-line {running ? 'is-connected' : ''}">
          {#if runtimeBusy}
            {running ? "Disconnecting…" : "Connecting…"}
          {:else if running}
            Connected — {connected?.name ?? "server"}
          {:else}
            Disconnected
          {/if}
        </p>
        {#if switchHint}
          <p class="hint">{switchHint}</p>
        {:else if settingsChanged}
          <p class="hint">Reconnect to apply changes.</p>
        {/if}
        {#if !running && (mainError || rt?.error)}
          <p class="error-line">{mainError || rt?.error}</p>
        {/if}
      </section>

      <section class="servers">
        <div class="list-header">
          <span class="list-title">Servers</span>
          <div class="list-actions">
            <button
              type="button"
              class="icon-btn"
              title="Update from disk"
              aria-label="Update from disk"
              onclick={updateFromDisk}
            >
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <polyline points="23 4 23 10 17 10" />
                <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" />
              </svg>
            </button>
            <button
              type="button"
              class="icon-btn"
              title="Ping all servers"
              aria-label="Ping all servers"
              disabled={pingBusy}
              onclick={pingAll}
            >
              {#if pingBusy}
                <span class="busy-dots">…</span>
              {:else}
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
                </svg>
              {/if}
            </button>
            <button
              type="button"
              class="icon-btn"
              title="Add server"
              aria-label="Add server"
              onclick={openNewServer}
            >
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <line x1="12" y1="5" x2="12" y2="19" />
                <line x1="5" y1="12" x2="19" y2="12" />
              </svg>
            </button>
          </div>
        </div>

        {#if servers.length === 0}
          <p class="empty">No servers yet. Add one to get started.</p>
        {:else}
          <ul class="server-list">
            {#each sortedServers as entry, index (entry.name)}
              <li class="server-row {settings.selected_server === entry.name ? 'selected' : ''}">
                <button
                  type="button"
                  class="server-select"
                  aria-pressed={settings.selected_server === entry.name}
                  onclick={() => selectServer(entry.name)}
                >
                  <span class="server-text">
                    <span class="server-name">{entry.name}</span>
                    {#if entry.error}
                      <span class="server-sub error-text">{entry.error}</span>
                    {:else}
                      <span class="server-sub">{entry.config.user || "No username"}</span>
                    {/if}
                  </span>
                  {#if pingResults[entry.name]}
                    <span class="ping-result">{pingResults[entry.name]}</span>
                  {/if}
                </button>
                <button
                  type="button"
                  class="icon-btn subtle"
                  title={`Configure ${entry.name}`}
                  aria-label={`Configure ${entry.name}`}
                  onclick={() => openServer(entry)}
                >
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <line x1="4" y1="7" x2="20" y2="7" />
                    <line x1="4" y1="17" x2="20" y2="17" />
                    <circle cx="9" cy="7" r="2" />
                    <circle cx="15" cy="17" r="2" />
                  </svg>
                </button>
              </li>
            {/each}
          </ul>
        {/if}
      </section>
    </main>
  {:else if view === "server"}
    <header class="topbar sub-bar">
      <button type="button" class="back-btn" aria-label="Back" onclick={backToMain}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M19 12H5M12 19l-7-7 7-7" />
        </svg>
        Back
      </button>
      <span class="screen-title">{edit.originalName ? "Server" : "New server"}</span>
      <span class="save-state {editSaveState}">{saveLabel(editSaveState)}</span>
    </header>

    <main class="form-view">
      {#if editError}
        <p class="error-line banner" role="alert">{editError}</p>
      {/if}
      <div class="form">
        <label class="field">
          <span>Name</span>
          <input
            type="text"
            bind:value={edit.entry.config.name}
            oninput={markEditDirty}
            placeholder="e.g. home"
            spellcheck="false"
            autocapitalize="off"
            autocomplete="off"
          />
        </label>
        <label class="field">
          <span>Server address</span>
          <input
            type="text"
            bind:value={edit.entry.config.server}
            oninput={markEditDirty}
            placeholder="proxy.example.com:20035"
            spellcheck="false"
            autocapitalize="off"
            autocomplete="off"
          />
        </label>
        <label class="field">
          <span>Decoy SNI</span>
          <input
            type="text"
            bind:value={edit.entry.config.decoy_sni}
            oninput={markEditDirty}
            placeholder="www.cloudflare.com"
            spellcheck="false"
            autocapitalize="off"
            autocomplete="off"
          />
        </label>
        <label class="field">
          <span>Username</span>
          <input
            type="text"
            bind:value={edit.entry.config.user}
            oninput={markEditDirty}
            placeholder="your username"
            spellcheck="false"
            autocapitalize="off"
            autocomplete="off"
          />
        </label>
        <div class="field">
          <label for="server-secret">PSK</label>
          <div class="secret-row">
            <input
              id="server-secret"
              type={showSecret ? "text" : "password"}
              bind:value={edit.entry.config.psk}
              oninput={markEditDirty}
              placeholder="64-character per-user PSK"
              spellcheck="false"
              autocapitalize="off"
              autocomplete="off"
            />
            <button type="button" class="btn" onclick={() => (showSecret = !showSecret)}>
              {showSecret ? "Hide" : "Show"}
            </button>
          </div>
        </div>
        <label class="field">
          <span>UDP routing</span>
          <select value={edit.entry.config.udp ? "all" : "dns"} onchange={onUdpModeChange}>
            <option value="all">UDP + DNS/53</option>
            <option value="dns">DNS/53 only</option>
          </select>
        </label>
      </div>
    </main>
  {:else}
    <header class="topbar sub-bar">
      <button type="button" class="back-btn" aria-label="Back" onclick={backFromSettings}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M19 12H5M12 19l-7-7 7-7" />
        </svg>
        Back
      </button>
      <span class="screen-title">Settings</span>
      <span class="save-state {settingsState}">{saveLabel(settingsState)}</span>
    </header>

    <main class="settings-view">
      {#if settingsError}
        <p class="error-line banner" role="alert">{settingsError}</p>
      {/if}

      <section class="setting-section">
        <h2>Appearance</h2>
        <div class="color-row">
          <label class="color-field">
            <span>Accent color</span>
            <span class="color-control">
              <input
                type="color"
                value={settings.accent}
                oninput={(e) => setColor("accent", e.currentTarget.value)}
                aria-label="Accent color"
              />
              <code>{settings.accent}</code>
            </span>
          </label>
          <label class="color-field">
            <span>Background color</span>
            <span class="color-control">
              <input
                type="color"
                value={settings.background}
                oninput={(e) => setColor("background", e.currentTarget.value)}
                aria-label="Background color"
              />
              <code>{settings.background}</code>
            </span>
          </label>
        </div>
      </section>

      <section class="setting-section">
        <h2>Connection</h2>
        <label class="field">
          <span>Listen address</span>
          <input
            type="text"
            bind:value={settings.listen}
            oninput={() => scheduleSettingsSave()}
            placeholder="127.0.0.1:1080"
            spellcheck="false"
            autocapitalize="off"
            autocomplete="off"
          />
        </label>
        <label class="field">
          <span>Ping query domain</span>
          <input
            type="text"
            bind:value={settings.ping_domain}
            oninput={() => scheduleSettingsSave()}
            placeholder="example.com"
            spellcheck="false"
            autocapitalize="off"
            autocomplete="off"
          />
        </label>
      </section>

      <section class="setting-section">
        <div class="section-head-row">
          <h2>Server settings</h2>
          {#if servers.length > 0}
            <select
              class="context-select"
              value={routingEntry?.name ?? ""}
              onchange={onRoutingContextChange}
              aria-label="Server to edit"
            >
              {#each sortedServers as entry (entry.name)}
                <option value={entry.name}>{entry.name}</option>
              {/each}
            </select>
          {/if}
        </div>

        {#if routingEntry}
          {#if routingError}
            <p class="error-line banner" role="alert">{routingError}</p>
          {/if}

          <label class="toggle-row">
            <input
              type="checkbox"
              checked={routingEntry.config.padding}
              onchange={onPaddingChange}
            />
            <span>
              <span class="toggle-title">Pad inner traffic</span>
              <span class="toggle-sub">Obfuscates traffic shape through the tunnel</span>
            </span>
          </label>

          <div class="routing">
            <h3>Routing</h3>

            <div class="default-row">
              <label for="default-outbound">Everything else</label>
              <select
                id="default-outbound"
                value={routingEntry.config.default_outbound}
                onchange={onDefaultOutboundChange}
              >
                {#each outboundOptions(routingEntry) as name (name)}
                  <option value={name}>{outboundLabel(name)}</option>
                {/each}
                <option value="__new__">New SOCKS5 outbound…</option>
              </select>
              {#if isCustomOutbound(routingEntry, routingEntry.config.default_outbound)}
                <button
                  type="button"
                  class="icon-btn subtle"
                  title="Edit SOCKS5 outbound"
                  aria-label="Edit SOCKS5 outbound"
                  onclick={() => openOutboundEditor(routingEntry?.config.default_outbound ?? null)}
                >
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M12 20h9" />
                    <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
                  </svg>
                </button>
              {/if}
            </div>

            {#if outboundEditor.open}
              <div class="outbound-editor">
                <span class="editor-title">
                  {outboundEditor.original ? "Edit SOCKS5 outbound" : "New SOCKS5 outbound"}
                </span>
                {#if outboundEditor.error}
                  <p class="error-line">{outboundEditor.error}</p>
                {/if}
                <div class="outbound-fields">
                  <input
                    type="text"
                    placeholder="Name"
                    bind:value={outboundEditor.name}
                    spellcheck="false"
                    autocapitalize="off"
                    autocomplete="off"
                    aria-label="SOCKS5 outbound name"
                  />
                  <input
                    type="text"
                    placeholder="host:port"
                    bind:value={outboundEditor.server}
                    spellcheck="false"
                    autocapitalize="off"
                    autocomplete="off"
                    aria-label="SOCKS5 outbound server"
                  />
                </div>
                <div class="editor-actions">
                  {#if outboundEditor.original}
                    <button type="button" class="text-btn danger" onclick={deleteOutboundEditor}>
                      Delete
                    </button>
                  {/if}
                  <span class="spacer"></span>
                  <button type="button" class="text-btn" onclick={cancelOutboundEditor}>Cancel</button>
                  <button type="button" class="text-btn accent" onclick={saveOutboundEditor}>Save</button>
                </div>
              </div>
            {/if}

            {#if routingEntry.config.routes.length === 0}
              <p class="empty">No rules. Everything uses the default outbound.</p>
            {:else}
              {#each routingEntry.config.routes as route, index (index)}
                <div class="rule">
                  <div class="rule-row">
                    <input
                      class="rule-domains"
                      type="text"
                      value={route.domains}
                      placeholder="Sites: example.com, *.lan"
                      spellcheck="false"
                      autocapitalize="off"
                      oninput={(e) => onRuleField(index, "domains", e.currentTarget.value)}
                      aria-label={`Rule ${index + 1} sites`}
                    />
                    <select
                      value={route.outbound}
                      onchange={(e) => onRuleOutboundChange(index, e)}
                      aria-label={`Rule ${index + 1} action`}
                    >
                      {#each outboundOptions(routingEntry) as name (name)}
                        <option value={name}>{outboundLabel(name)}</option>
                      {/each}
                      <option value="__new__">New SOCKS5 outbound…</option>
                    </select>
                    {#if isCustomOutbound(routingEntry, route.outbound)}
                      <button
                        type="button"
                        class="icon-btn subtle"
                        title="Edit SOCKS5 outbound"
                        aria-label="Edit SOCKS5 outbound"
                        onclick={() => openOutboundEditor(route.outbound)}
                      >
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                          <path d="M12 20h9" />
                          <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
                        </svg>
                      </button>
                    {/if}
                    <button
                      type="button"
                      class="icon-btn subtle"
                      title="Remove rule"
                      aria-label={`Remove rule ${index + 1}`}
                      onclick={() => removeRoutingRule(index)}
                    >
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5" />
                      </svg>
                    </button>
                  </div>
                  <div class="rule-fields">
                    <label>
                      <span>Protocol</span>
                      <select
                        value={route.protocol}
                        onchange={(e) => onRuleField(index, "protocol", e.currentTarget.value)}
                      >
                        <option value="both">TCP &amp; UDP</option>
                        <option value="tcp">TCP only</option>
                        <option value="udp">UDP only</option>
                      </select>
                    </label>
                    <label>
                      <span>Ports</span>
                      <input
                        type="text"
                        value={route.ports}
                        placeholder="Any"
                        spellcheck="false"
                        autocapitalize="off"
                        oninput={(e) => onRuleField(index, "ports", e.currentTarget.value)}
                      />
                    </label>
                    <label>
                      <span>Addresses</span>
                      <input
                        type="text"
                        value={route.ips}
                        placeholder="Any"
                        spellcheck="false"
                        autocapitalize="off"
                        oninput={(e) => onRuleField(index, "ips", e.currentTarget.value)}
                      />
                    </label>
                  </div>
                </div>
              {/each}
            {/if}

            <div class="routing-actions">
              <button type="button" class="text-btn accent" onclick={addRoutingRule}>
                + Add rule
              </button>
              {#if otherServers.length > 0}
                <span class="import-group">
                  <select
                    value={importSelection}
                    onchange={onImportSelect}
                    aria-label="Server to import rules from"
                  >
                    <option value="">Import from…</option>
                    {#each otherServers as other (other.name)}
                      <option value={other.name}>{other.name}</option>
                    {/each}
                  </select>
                  <button
                    type="button"
                    class="text-btn accent"
                    disabled={!importSelection}
                    onclick={requestImport}
                  >
                    Import
                  </button>
                </span>
              {/if}
            </div>

            {#if importConfirm}
              <div class="confirm-row">
                <span>
                  Replace {routingEntry.config.routes.length} rule{routingEntry.config.routes.length === 1 ? "" : "s"} with rules from {importConfirm.from}?
                </span>
                <button type="button" class="text-btn danger" onclick={confirmImport}>Replace</button>
                <button type="button" class="text-btn" onclick={() => (importConfirm = null)}>Cancel</button>
              </div>
            {/if}

            <p class="routing-state {routingState}">{saveLabel(routingState)}</p>
          </div>
        {:else}
          <p class="empty">No servers yet. Add a server from the main screen first.</p>
        {/if}
      </section>
    </main>
  {/if}
</div>