---
name: Codex Pool

description: A graphite and cobalt workspace for pooled AI access, setup, and analytics.
colors:
  void: "#08090b"
  console: "#16171b"
  code-well: "#090a0e"
  ink: "#f5f5f6"
  muted-ink: "#a7abb4"
  subtle-ink: "#898e99"
  disabled-ink: "#737373"
  ice: "#93bbff"
  peach: "#ffb786"
  outer-rule: "#222328"
  inner-rule: "#292b30"
  strong-rule: "#3a3c42"
  success: "#69d6b2"
  error: "#ff8f87"
typography:
  display:
    fontFamily: "Cormorant Garamond, Georgia, serif"
    fontSize: "2rem"
    fontWeight: 400
    lineHeight: 1.1
    letterSpacing: "normal"
  title:
    fontFamily: "Inter Variable, system-ui, sans-serif"
    fontSize: "1.75rem"
    fontWeight: 590
    lineHeight: 1.2
    letterSpacing: "-0.045em"
  body:
    fontFamily: "Inter Variable, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: "-0.015em"
  label:
    fontFamily: "Inter Variable, system-ui, sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 500
    lineHeight: 1.2
    letterSpacing: "-0.01em"
  code:
    fontFamily: "IBM Plex Mono, ui-monospace, monospace"
    fontSize: "0.8125rem"
    fontWeight: 400
    lineHeight: 1.75
rounded:
  control: "8px"
  field: "8px"
  panel: "19px"
  group: "13px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "40px"
components:
  button-primary:
    backgroundColor: "{colors.ice}"
    textColor: "{colors.void}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "12px 20px"
  button-secondary:
    backgroundColor: "{colors.console}"
    textColor: "{colors.muted-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "12px 20px"
  input:
    backgroundColor: "{colors.code-well}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.field}"
    padding: "12px 14px"
  panel:
    backgroundColor: "{colors.console}"
    textColor: "{colors.ink}"
    rounded: "{rounded.panel}"
    padding: "16px"
---

## Overview

The pool has two starting points. Operators need to see which provider carries the work and when its accounts might stop accepting it. An invited guest needs a working command, not a tour of the pool. Keep those paths separate even though they share navigation.

### Visual language

- Use near-black for the page and graphite for interactive surfaces. Separate regions with spacing and tonal changes. Reserve hairlines for adjacent actions and rows, and shadows for overlays.
- The sign-in crest is also the workspace logo. Keep provider readiness and in-flight work in the provider heading, without a decorative backdrop. Reserve tool art for Setup. Never lay noise over type.
- Use dither-kit for data, not simulated chart graphics. The blue request trace, activity bars and quota tracks represent different units. Label them. Peach dots on the timeline mark a possible gap between the 99% routing cutoff and a white reset tick. Pair warnings with text.
- Use self-hosted Inter for controls, prose and tabular figures, IBM Plex Mono for code and model IDs, and Cormorant Garamond only at entry. Use 25–30px page titles, 17px section titles, and 12–14px labels and rows. Reserve larger numbers for the main reading in each view.
- Ice blue identifies the selection, white the main copy or add action. Give inactive choices less contrast without hiding them. Use a clear focus outline and never rely on color alone for a state.

### Workspace hierarchy

The sticky header carries a grouped workspace selector, relevant refresh and lock actions, identity and sign-out. The desktop rail pairs every shortcut icon with a permanently visible label. Below 961px, use the selector alone. Keep role restrictions identical in both places. Allow for the header height when scrolling to a selection.

- **Overview:** compare every provider together, including idle providers. Show pool traffic and token burn over 24 hourly buckets, with the current hour marked partial. Keep the 30-day cost comparison separate. Order rows by request share and show current readiness alongside demand. Each row opens the corresponding provider, not an in-place filter.
- **Providers:** keep cross-provider account search and the attention queue available. Selecting a provider scopes Accounts, Quota and Usage together. People and Models have their own period, separate from the traffic chart’s fixed window. Preserve account links. Signed-in operators can manage accounts directly. Confirm the action for the specific account without asking for another credential.
- **Provider quota:** align measured usage, estimated time to cutoff and reset on one scale. Never sum seat percentages or project an unknown duration. Open the same account inspector from the timeline and the account list.
- **Insights:** lead with daily API cost, token burn, known subscription charges and the estimated subsidy on matched traffic. Use the same UTC dates on both sides. Separate hourly usage attribution, plan-level cutoff risk, and failed attempts from the billing comparison.
- **Quota waste:** lead with confirmed resets. Let operators inspect the readings behind each average and distinguish unused bounds from current quota. Present one independent removal per compatible plan, not repeated advice per login.
- **Members:** a person opens activity across all providers for the chosen period. Show that scope above the totals. Combine devices in each UTC bucket and leave time for idle hours. Use days for periods longer than a week. Put profile metadata below usage.

### Setup

Start with tool choice and one copyable command. Use the invite’s active default device without prompting. Keep separate devices selectable, and never select a revoked credential. Detect the shell, allow an override and make installation optional for tools that need it. Follow the command with a privacy reminder, a first message and a direct link to personal usage. Keep manual configuration collapsed.

For API examples keep the selected model and language above the steps. Match the environment command to the shell and use an environment variable in the example. Never put a key in a download. Long commands wrap inside their well; copy must preserve exact text and show failures.

### Operator API Keys

The operator-key screen is a security ceremony, not a generic settings list. Permission and expiry are explicit before issue. The one-time secret receives a command well and an acknowledgement action; after dismissal only label, scope, status, expiry, creation and last-use metadata remain. Read-only and read + write must never be communicated by color alone. Revocation and replacement stay adjacent to the affected key, and recent-authentication errors tell the operator to sign in again rather than weakening the gate.

### Operator UI implementation contract

The authenticated operator surfaces use a small set of shared control rules, in `web/src/workspace.css`, layered over `web/src/styles.css`:

- aim for 44px touch targets on phones and tablets; use compact controls on desktop;
- primary, quiet, destructive, and copy actions share the same geometry and focus treatment;
- long identifiers and commands wrap inside their column instead of expanding the page;
- dense desktop data becomes a reduced grid or stacked surface below 760px;
- the account inspector is a keyboard-contained dialog on mobile, with Escape, focus restoration, body-scroll locking, and a dismissible backdrop;
- reduced-motion preferences disable decorative transitions and animations.

New operator UI should use these contracts rather than introducing a view-specific button or breakpoint system.
