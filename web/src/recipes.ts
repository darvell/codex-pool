import type { ModelDescriptor } from "./types";

export const languages = ["Python", "TypeScript", "curl"] as const;
export type Language = (typeof languages)[number];
export function apiStyle(model: ModelDescriptor) {
  if (/embedding/i.test(model.id)) return null;
  if (model.provider === "codex") return "Responses";
  if (model.provider === "antigravity") return "Chat Completions";
  if (model.protocol === "anthropic") return "Messages";
  if (model.protocol === "gemini") return "Gemini";
  return model.protocol === "openai" ? "Chat Completions" : null;
}

// A model ID is catalog data, not shell or program source.
const sh = (s: string) => "'" + s.replaceAll("'", "'\\''") + "'";
export function recipe(model: ModelDescriptor, origin: string, language: Language, windows = false) {
  const style = apiStyle(model);
  if (!style) return null;
  const anthropic = style === "Messages";
  const gemini = style === "Gemini";
  const responses = style === "Responses";
  const url = anthropic || gemini ? origin : origin + "/v1";
  const endpoint = gemini
    ? `/v1beta/models/${encodeURIComponent(model.id)}:generateContent`
    : anthropic
      ? "/v1/messages"
      : responses
        ? "/v1/responses"
        : "/v1/chat/completions";
  const prompt = "Reply with hello.";
  const messages = [{ role: "user", content: prompt }];
  const payload = JSON.stringify(
    gemini
      ? { contents: [{ parts: [{ text: prompt }] }] }
      : responses
        ? { model: model.id, input: prompt }
        : { model: model.id, ...(anthropic ? { max_tokens: 512 } : {}), messages },
  );
  const id = JSON.stringify(model.id);
  const python = language === "Python";
  const pythonCommand = windows ? "py" : "python3";
  const file = python ? "hello.py" : language === "curl" ? "hello.sh" : "hello.ts";
  const pkg = anthropic ? "anthropic" : "openai";
  const install =
    language === "curl"
      ? ""
      : python
        ? gemini
          ? ""
          : `${pythonCommand} -m pip install ${pkg}`
        : `npm install ${gemini ? "" : anthropic ? "@anthropic-ai/sdk " : "openai "}tsx`;
  const run = python ? `${pythonCommand} hello.py` : language === "curl" ? "sh hello.sh" : "npx tsx hello.ts";
  let code: string;
  if (language === "curl") {
    const auth = anthropic
      ? '-H "x-api-key: $POOL_API_KEY" \\\n  -H "anthropic-version: 2023-06-01"'
      : '-H "Authorization: Bearer $POOL_API_KEY"';
    code = `curl -fsS ${sh(origin + endpoint)} \\\n  ${auth} \\\n  -H 'Content-Type: application/json' \\\n  -d ${sh(payload)}`;
  } else if (gemini) {
    code = python
      ? `import json, os, urllib.request

request = urllib.request.Request(${JSON.stringify(origin + endpoint)},
    data=json.dumps(${payload}).encode(),
    headers={"Authorization": "Bearer " + os.environ["POOL_API_KEY"], "Content-Type": "application/json"})
with urllib.request.urlopen(request) as response:
    print(json.load(response)["candidates"][0]["content"]["parts"][0]["text"])`
      : `async function main() {
  const response = await fetch(${JSON.stringify(origin + endpoint)}, {
    method: "POST",
    headers: { Authorization: "Bearer " + process.env.POOL_API_KEY, "Content-Type": "application/json" },
    body: JSON.stringify(${payload}),
  });
  if (!response.ok) throw new Error(await response.text());
  console.log((await response.json()).candidates[0].content.parts[0].text);
}
main();`;
  } else {
    const name = anthropic ? "Anthropic" : "OpenAI";
    const method = anthropic ? "messages" : responses ? "responses" : "chat.completions";
    const output = anthropic ? "content" : responses ? "output_text" : "choices[0].message.content";
    const args = responses
      ? `input="${prompt}"`
      : `${anthropic ? "max_tokens=512, " : ""}messages=${JSON.stringify(messages)}`;
    code = python
      ? `import os
from ${pkg} import ${name}

client = ${name}(base_url="${url}", api_key=os.environ["POOL_API_KEY"])
reply = client.${method}.create(model=${id}, ${args})
print(reply.${output})`
      : `import ${name} from "${anthropic ? "@anthropic-ai/sdk" : pkg}";

const client = new ${name}({ baseURL: "${url}", apiKey: process.env.POOL_API_KEY });
async function main() {
  const reply = await client.${method}.create(${JSON.stringify(JSON.parse(payload), null, 2).replaceAll("\n", "\n  ")});
  console.log(reply.${output});
}
main();`;
  }
  return { style, url, endpoint, install, run, file, code };
}
