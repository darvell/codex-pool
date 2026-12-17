import { Box } from "lucide-react";
import type { Provider } from "./types";
import codex from "@lobehub/icons-static-svg/icons/openai.svg";
import claude from "@lobehub/icons-static-svg/icons/claude-color.svg";
import gemini from "@lobehub/icons-static-svg/icons/gemini-color.svg";
import antigravity from "@lobehub/icons-static-svg/icons/antigravity-color.svg";
import grok from "@lobehub/icons-static-svg/icons/grok.svg";
import kimi from "@lobehub/icons-static-svg/icons/kimi.svg";
import minimax from "@lobehub/icons-static-svg/icons/minimax-color.svg";
import mistral from "@lobehub/icons-static-svg/icons/mistral-color.svg";
import zai from "@lobehub/icons-static-svg/icons/zai.svg";
import xiaomi from "@lobehub/icons-static-svg/icons/xiaomimimo.svg";
import opencode_go from "@lobehub/icons-static-svg/icons/opencode.svg";

const marks: Partial<Record<Provider, string>> = {
  codex, claude, gemini, antigravity, grok, kimi, minimax, mistral, mistral_vibe: mistral, zai, xiaomi, opencode_go,
};

export function ProviderIcon({ type }: { type: Provider }) {
  const src = marks[type];
  return src ? <img className={[codex, grok, kimi, zai, xiaomi, opencode_go].includes(src) ? "provider-icon mono" : "provider-icon"} alt="" src={src} width="20" height="20" />
    : <Box className="provider-icon" aria-hidden="true" />;
}
