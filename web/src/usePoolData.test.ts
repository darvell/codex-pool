import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, createElement } from "react";
import type { Root } from "react-dom/client";
import { JSDOM } from "jsdom";
import type { View } from "./navigation";
import { usePoolData } from "./usePoolData";
import { mutateAccount, reloadAccounts } from "./api";

const operator = { id: "operator-test", kind: "operator", status: "active" } as const;
let root: Root;
let dom: JSDOM;
let fetcher: ReturnType<typeof vi.fn>;

function PoolDataView({ view = "quota-waste" }: { view?: View }) {
  const data = usePoolData(operator, view);
  return createElement(
    "div",
    null,
    createElement(
      "button",
      {
        onClick: () => {
          void data.refresh();
        },
      },
      "Refresh",
    ),
    createElement("button", { onClick: () => void data.refresh(true) }, "Poll"),
    createElement("button", { onClick: () => data.setQuotaWasteDays(90) }, "90 days"),
    createElement(
      "pre",
      null,
      JSON.stringify({
        accounts: data.stats?.total_accounts,
        roster: data.adminAccounts?.length,
        hours: data.signal?.hourly.length,
        models: data.models.map((model) => model.id),
        quotaDays: data.quotaWaste?.days,
        error: data.error,
        failuresError: data.failureInsightsError,
        quotaError: data.quotaWasteError,
      }),
    ),
  );
}

beforeEach(async () => {
  dom = new JSDOM('<div id="root"></div>', { url: "https://pool.test" });
  vi.stubGlobal("window", dom.window);
  vi.stubGlobal("document", dom.window.document);
  vi.stubGlobal("navigator", dom.window.navigator);
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  fetcher = vi.fn();
  vi.stubGlobal("fetch", fetcher);
  const { createRoot } = await import("react-dom/client");
  root = createRoot(document.getElementById("root")!);
  await act(async () => root.render(createElement(PoolDataView)));
});

afterEach(async () => {
  await act(async () => root.unmount());
  dom.window.close();
  vi.unstubAllGlobals();
});

async function click(label: string) {
  const button = [...document.querySelectorAll("button")].find((item) => item.textContent === label)!;
  await act(async () => button.click());
}

function displayed() {
  return JSON.parse(document.querySelector("pre")!.textContent!);
}

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function coreResponse(path: string, generation: number) {
  if (path === "/admin/accounts") return response(Array(generation).fill({}));
  if (path === "/api/pool/stats") {
    return response({ total_accounts: generation });
  }
  if (path.startsWith("/api/pool/signal")) {
    return response({ hourly: Array(generation).fill({}) });
  }
  if (path === "/api/pool/catalog") {
    return response({ models: [{ id: `model-${generation}` }] });
  }
  if (path.startsWith("/api/pool/failure-insights")) {
    return response({ groups: [], total: generation });
  }
  throw new Error(`Unexpected request ${path}`);
}

describe("pool data refresh", () => {
  it("uses the current session and CSRF cookie for account actions and reload", async () => {
    document.cookie = "pool_csrf=first";
    fetcher.mockImplementation(async () => new Response("ok"));
    await mutateAccount("seat one", "disable");
    document.cookie = "pool_csrf=second";
    await reloadAccounts();
    expect(fetcher.mock.calls).toEqual([
      ["/admin/accounts/seat%20one/disable", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": "first" } }],
      ["/admin/reload", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": "second" } }],
    ]);
  });

  it("clears stale controls but keeps account stats if the roster fails, and retries on refresh", async () => {
    let fail = false;
    fetcher.mockImplementation(async (path: string) => path === "/admin/accounts" && fail ? response({}, 503) : coreResponse(path, 2));
    await act(async () => root.render(createElement(PoolDataView, { view: "accounts" })));
    await click("Refresh");
    expect(displayed().roster).toBe(2);
    fail = true;
    await click("Poll");
    expect(displayed().roster).toBeUndefined();
    expect(displayed().accounts).toBe(2);
    expect(displayed().error).toContain("controls");
    fail = false;
    await click("Refresh");
    expect(displayed()).toMatchObject({ roster: 2, error: "" });
  });
  it("loads only the visible workspace and isolates report errors", async () => {
    let failSignal = false;
    fetcher.mockImplementation(async (path: string) => {
      if (path.includes("failure-insights")) return response({ error: "failures unavailable" }, 503);
      if (path.includes("quota-waste")) return response({ error: "quota unavailable" }, 503);
      if (path.includes("signal") && failSignal) return response({ error: "signal unavailable" }, 503);
      return coreResponse(path, 1);
    });
    const open = async (view: View) => {
      fetcher.mockClear();
      await act(async () => root.render(createElement(PoolDataView, { view })));
      await click("Refresh");
    };
    await open("pulse");
    expect(fetcher.mock.calls.map((call) => call[0])).toEqual(["/api/pool/stats"]);
    await open("accounts");
    expect(fetcher.mock.calls.map((call) => call[0])).toEqual(["/api/pool/stats", "/admin/accounts"]);
    expect(displayed()).toMatchObject({ accounts: 1, roster: 1 });
    await open("models");
    expect(fetcher.mock.calls.map((call) => call[0])).toEqual(["/api/pool/catalog"]);
    expect(displayed().models).toEqual(["model-1"]);
    await open("insights");
    expect(displayed()).toMatchObject({ hours: 1, error: "", failuresError: "failures unavailable" });
    failSignal = true;
    await click("Refresh");
    expect(displayed()).toMatchObject({ hours: 1, error: "signal unavailable" });
    await open("quota-waste");
    expect(displayed()).toMatchObject({ error: "", quotaError: "quota unavailable" });
  });

  it("keeps an unfinished refresh across a polling tick", async () => {
    let finish!: (value: Response) => void;
    fetcher.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }));
    await click("Refresh");
    await click("Poll");
    expect(fetcher).toHaveBeenCalledTimes(1);
    await act(async () => finish(response({ days: 30 })));
    expect(displayed().quotaDays).toBe(30);
  });

  it("ignores a quota response from an older history window", async () => {
    let resolveOld!: (value: Response) => void;
    const older = new Promise<Response>((resolve) => {
      resolveOld = resolve;
    });
    fetcher.mockImplementation(async (path: string) => {
      if (path === "/api/pool/quota-waste?days=30") {
        return older;
      }
      if (path === "/api/pool/quota-waste?days=90") {
        return response({ days: 90 });
      }
      return coreResponse(path, 1);
    });
    await click("Refresh");
    expect(fetcher).toHaveBeenCalledWith("/api/pool/quota-waste?days=30", expect.anything());
    const original = fetcher.mock.calls[0][1].signal;
    await click("90 days");
    await click("Refresh");
    expect(original.aborted).toBe(true);
    expect(displayed().quotaDays).toBe(90);
    await act(async () => resolveOld(response({ days: 30 })));
    expect(displayed().quotaDays).toBe(90);
  });
});
