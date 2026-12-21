import { expect, it } from "vitest";
import type { ImpactSeat, ImpactRow } from "./api";
import { combineImpact } from "./QuotaImpact";

const row: ImpactRow = {
  kind: "login", person: "a", label: "", only: 3, shared: 4, events: 10,
  billable: 900, cached: 6000, output: 30, reasoning: 20, value: 1, last: 4000,
};
const seat: ImpactSeat = {
  accounts: ["one"], plan: "pro", points: 8, steps: 3, seconds: 900, latest: 5000, breaks: 0,
  mixed: { login: 4 }, rows: [row, { ...row, person: "b", only: 0 }],
};

it("counts mixed quota once across logins and leaves unexplained movement visible", () => {
  const report = combineImpact([seat, { ...seat, accounts: ["two"] }], "login");
  expect(report).toMatchObject({ total: 16, mixed: 8, solo: 6, unknown: 2, seconds: 1800 });
  expect(report.rows[0]).toMatchObject({ events: 20, only: 6, shared: 8, cached: 12000, value: 2 });
  expect(row.events).toBe(10);
});

it("does not combine the same network source across logins", () => {
  const rows = seat.rows.map(r => ({ ...r, label: "office", kind: "origin" as const }));
  expect(combineImpact([{ ...seat, rows }], "origin").rows).toHaveLength(2);
});
