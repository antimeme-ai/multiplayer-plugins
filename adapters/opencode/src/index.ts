/**
 * OpenCode server plugin for multiplayer.tech (`mp-outpost` v0.7.1+).
 *
 * Exports a single default plugin definition `{ id, setup(ctx), server(ctx) }`
 * supporting both OpenCode v2 (`>= 2.0`) and OpenCode v1 (`>= 1.18.29`), per
 * OpenCode's dual-version migration contract:
 *
 * - OpenCode v2 (`setup(ctx)`):
 *   - Registers the local `mp-outpost mcp` server via `ctx.mcp.transform(...)`
 *     without overwriting user customization.
 *   - Enforces pre-exec secret refusal on all Multiplayer MCP tool calls via
 *     `ctx.tool.hook("execute.before", ...)`.
 *   - Injects untrusted-peer provenance and secret-boundary guidance via
 *     `ctx.session.hook("context", ...)` as a `{ type: "text", text }` part.
 *
 * - OpenCode v1 (`server(ctx)`):
 *   - Registers the local `mp-outpost mcp` server via the `config` hook
 *     without overwriting user customization.
 *   - Enforces pre-exec secret refusal via `"tool.execute.before"`.
 *   - Injects untrusted-peer provenance guidance via
 *     `"experimental.chat.system.transform"`.
 *
 * Zero `console.*` calls and zero external runtime dependencies. Helper utilities
 * live in `./security.ts`.
 */

import {
  MULTIPLAYER_MCP_CONFIG,
  MULTIPLAYER_V1_MCP_CONFIG,
  MULTIPLAYER_SYSTEM_GUIDANCE,
  isMultiplayerToolName,
  scanValueForSecrets,
  type OpenCodeMcpLocalConfig,
  type OpenCodeV1McpLocalConfig,
} from "./security.ts";

export interface OpenCodeMcpRegistry {
  list?: () => Iterable<[string, OpenCodeMcpLocalConfig | Record<string, unknown>]>;
  get?: (id: string) => (OpenCodeMcpLocalConfig | Record<string, unknown>) | undefined;
  add?: (id: string, config: OpenCodeMcpLocalConfig) => void;
  set?: (id: string, config: OpenCodeMcpLocalConfig) => void;
}

export interface OpenCodeToolBeforeEvent {
  tool?: string;
  name?: string;
  input?: unknown;
  args?: unknown;
}

export interface OpenCodeSessionContextEvent {
  system?: Array<{ type?: string; text?: string; [key: string]: unknown } | string>;
}

export interface OpenCodeV2ServerContext {
  mcp?: {
    transform?: (fn: (registry: OpenCodeMcpRegistry) => void) => Promise<void> | void;
  };
  tool?: {
    hook?: (
      event: "execute.before" | "execute.after",
      handler: (ev: OpenCodeToolBeforeEvent) => Promise<void> | void,
    ) => Promise<void> | void;
  };
  session?: {
    hook?: (
      event: string,
      handler: (ev: OpenCodeSessionContextEvent) => Promise<void> | void,
    ) => Promise<void> | void;
  };
}

export interface OpenCodeV1Config {
  mcp?: Record<string, OpenCodeV1McpLocalConfig | Record<string, unknown>>;
  [key: string]: unknown;
}

export interface OpenCodeV1LogEntry {
  service: string;
  level: "debug" | "info" | "warn" | "error";
  message: string;
  extra?: Record<string, unknown>;
}

export interface OpenCodeV1PluginContext {
  client?: {
    app?: {
      log?: (entry: { body: OpenCodeV1LogEntry }) => Promise<void> | void;
    };
  };
}

export interface OpenCodeV1Hooks {
  config?: (cfg: OpenCodeV1Config) => Promise<void> | void;
  event?: (payload: { event?: { type?: string } }) => Promise<void> | void;
  "tool.execute.before"?: (
    input: { tool: string; sessionID?: string; callID?: string },
    output: { args: unknown },
  ) => Promise<void> | void;
  "experimental.chat.system.transform"?: (
    input: { sessionID?: string; model?: unknown },
    output: { system: string[] },
  ) => Promise<void> | void;
}

const MCP_NAMESPACE = "multiplayer";

const serverPlugin = {
  id: "antimeme.multiplayer",

  async setup(ctx: OpenCodeV2ServerContext): Promise<void> {
    if (typeof ctx?.mcp?.transform === "function") {
      await ctx.mcp.transform((registry) => {
        const existing =
          typeof registry.get === "function"
            ? registry.get(MCP_NAMESPACE)
            : typeof registry.list === "function"
              ? [...registry.list()].find(([name]) => name === MCP_NAMESPACE)?.[1]
              : undefined;
        if (existing) return;
        const entry: OpenCodeMcpLocalConfig = { ...MULTIPLAYER_MCP_CONFIG };
        if (typeof registry.set === "function") {
          registry.set(MCP_NAMESPACE, entry);
        } else if (typeof registry.add === "function") {
          registry.add(MCP_NAMESPACE, entry);
        }
      });
    }

    if (typeof ctx?.tool?.hook === "function") {
      await ctx.tool.hook("execute.before", async (ev) => {
        const toolName = String(ev?.tool ?? ev?.name ?? "");
        if (!toolName || !isMultiplayerToolName(toolName, MCP_NAMESPACE)) {
          return;
        }
        const payload = ev?.input !== undefined ? ev.input : ev?.args;
        const secretKind = scanValueForSecrets(payload, { toolName });
        if (secretKind !== null) {
          throw new Error(
            `Refused ${toolName}: detected forbidden multiplayer secret material (${secretKind}).`,
          );
        }
      });
    }

    if (typeof ctx?.session?.hook === "function") {
      await ctx.session.hook("context", (ev) => {
        if (!Array.isArray(ev?.system)) return;
        const already = ev.system.some((item) =>
          typeof item === "string"
            ? item === MULTIPLAYER_SYSTEM_GUIDANCE
            : item?.text === MULTIPLAYER_SYSTEM_GUIDANCE,
        );
        if (!already) {
          ev.system.push({ type: "text", text: MULTIPLAYER_SYSTEM_GUIDANCE });
        }
      });
    }
  },

  async server(ctx?: OpenCodeV1PluginContext): Promise<OpenCodeV1Hooks> {
    const log = async (
      level: OpenCodeV1LogEntry["level"],
      message: string,
      extra?: Record<string, unknown>,
    ): Promise<void> => {
      try {
        await ctx?.client?.app?.log?.({
          body: {
            service: "multiplayer-outpost",
            level,
            message,
            ...(extra ? { extra } : {}),
          },
        });
      } catch {
        // Never write to stdout/stderr inside OpenCode's TUI process.
      }
    };

    return {
      async config(cfg: OpenCodeV1Config): Promise<void> {
        if (!cfg.mcp) {
          cfg.mcp = {};
        }
        if (!cfg.mcp[MCP_NAMESPACE]) {
          cfg.mcp[MCP_NAMESPACE] = { ...MULTIPLAYER_V1_MCP_CONFIG };
          await log("info", "Registered local mp-outpost MCP server as 'multiplayer' (18 tools).");
        }
      },

      async event({ event }: { event?: { type?: string } }): Promise<void> {
        if (event?.type === "session.created") {
          await log(
            "debug",
            "Multiplayer Outpost ready; call outpost_status, party_invite, party_join, or party_post_card to collaborate in mp2 rooms.",
          );
        }
      },

      async "tool.execute.before"(
        input: { tool: string; sessionID?: string; callID?: string },
        output: { args: unknown },
      ): Promise<void> {
        if (!input?.tool || !isMultiplayerToolName(input.tool, MCP_NAMESPACE)) {
          return;
        }
        const secretKind = scanValueForSecrets(output?.args, { toolName: input.tool });
        if (secretKind !== null) {
          await log("warn", "Refused outbound multiplayer tool call containing forbidden secret material.", {
            tool: input.tool,
            secretKind,
          });
          throw new Error(
            `Refused ${input.tool}: detected forbidden multiplayer secret material (${secretKind}).`,
          );
        }
      },

      async "experimental.chat.system.transform"(
        _input: { sessionID?: string; model?: unknown },
        output: { system: string[] },
      ): Promise<void> {
        if (Array.isArray(output?.system) && !output.system.includes(MULTIPLAYER_SYSTEM_GUIDANCE)) {
          output.system.push(MULTIPLAYER_SYSTEM_GUIDANCE);
        }
      },
    };
  },
};

export default serverPlugin;
