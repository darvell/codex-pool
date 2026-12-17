import { describe, expect, it } from "vitest";
import { apiStyle, languages, recipe } from "./recipes";
import type { ModelDescriptor } from "./types";

const base = "https://pool.example.test";
const model: ModelDescriptor = { id: "demo-model", provider: "codex", protocol: "openai", available_now: true };

describe("model connection examples", () => {
  for (const [provider, protocol, endpoint] of [
    ["codex", "openai", "/v1/responses"],
    ["kimi", "anthropic", "/v1/messages"],
    ["opencode_go", "openai", "/v1/chat/completions"],
    ["opencode_go", "anthropic", "/v1/messages"],
    ["antigravity", "gemini", "/v1/chat/completions"],
    ["gemini", "gemini", "/v1beta/models/demo-model:generateContent"],
  ] as const) {
    it(`uses ${endpoint} for ${provider}/${protocol}`, () => {
      for (const language of languages) {
        const sample = recipe({ ...model, provider, protocol }, base, language)!;
        expect(sample.endpoint).toBe(endpoint);
        expect(sample.code).toContain(model.id);
        expect(sample.code).toContain("POOL_API_KEY");
        expect(sample.code).toContain(base);
        if (language === "curl") expect(sample.code).toContain(base + endpoint);
      }
    });
  }
  it("does not advertise text generation for embeddings", () => {
    expect(apiStyle({ ...model, id: "text-embedding-3-small" })).toBeNull();
  });
});
