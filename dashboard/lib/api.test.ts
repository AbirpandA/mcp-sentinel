import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "./api";

function mockFetch(status: number, body: unknown, contentType = "application/json") {
  const fn = vi.fn(async (_url: string, _init?: RequestInit) => new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "content-type": contentType } }));
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => vi.unstubAllGlobals());

describe("api", () => {
  it("starts a scan and returns its id", async () => {
    const fetchFn = mockFetch(202, { id: "scan-1" });
    await expect(api.startScan()).resolves.toEqual({ id: "scan-1", alreadyRunning: false });
    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe("http://localhost:8080/api/scans");
    expect(init?.method).toBe("POST");
    expect(init?.body).toBe(JSON.stringify({ repin: false }));
  });

  it("attaches to the running scan on 409", async () => {
    mockFetch(409, { error: "scan_running", id: "scan-busy" });
    await expect(api.startScan(true)).resolves.toEqual({ id: "scan-busy", alreadyRunning: true });
  });

  it("lists scans and loads one", async () => {
    const fetchFn = mockFetch(200, [{ id: "a", status: "done" }]);
    await expect(api.listScans()).resolves.toEqual([{ id: "a", status: "done" }]);
    expect(fetchFn.mock.calls[0][0]).toBe("http://localhost:8080/api/scans?limit=50");
    mockFetch(200, { id: "a", score: 90 });
    await expect(api.getScan("a")).resolves.toMatchObject({ score: 90 });
  });

  it("encodes ids in paths", async () => {
    const fetchFn = mockFetch(200, {});
    await api.getScan("a/b");
    expect(fetchFn.mock.calls[0][0]).toBe("http://localhost:8080/api/scans/a%2Fb");
    expect(api.streamUrl("x y")).toBe("http://localhost:8080/api/scans/x%20y/stream");
    expect(api.reportUrl("s1")).toBe("http://localhost:8080/api/scans/s1/report.md");
  });

  it("calls demo controls with POST, and state with GET", async () => {
    const fetchFn = mockFetch(200, { mode: "patched" });
    await api.demo("patch");
    expect(fetchFn.mock.calls[0][0]).toBe("http://localhost:8080/api/demo/patch");
    expect(fetchFn.mock.calls[0][1]?.method).toBe("POST");
    await api.demoState();
    expect(fetchFn.mock.calls[1][1]?.method).toBe("GET");
  });

  it("explains engine errors and an unreachable engine", async () => {
    mockFetch(404, { error: "not_found" });
    await expect(api.getScan("nope")).rejects.toThrow(/404.*not_found/);
    mockFetch(502, { error: "sandbox_unreachable", message: "dial tcp" });
    await expect(api.demo("rug-pull")).rejects.toThrow(/sandbox_unreachable: dial tcp/);
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("fetch failed"); }));
    const err = await api.listScans().catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toMatch(/Can't reach the engine at http:\/\/localhost:8080.*audit serve/);
  });
});
