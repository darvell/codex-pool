import { useCallback, useEffect, useRef, useState } from "react";
import type { View } from "./navigation";
import { loadAdminAccounts, loadPoolStats, loadSignalAnalytics, loadFailureInsights, loadModelCatalog, loadQuotaWaste } from "./api";
import type {
  PassportPrincipal,
  AdminAccount,
  PoolStats,
  SignalAnalytics,
  FailureInsightsResponse,
  QuotaWasteResponse,
  ModelDescriptor,
} from "./types";

export function usePoolData(passport: PassportPrincipal | null, view: View) {
  const [stats, setStats] = useState<PoolStats | null>(null);
  const [adminAccounts, setAdminAccounts] = useState<AdminAccount[] | null>(null);
  const [signal, setSignal] = useState<SignalAnalytics | null>(null);
  const [failureInsights, setFailureInsights] = useState<FailureInsightsResponse | null>(null);
  const [failureInsightsError, setFailureInsightsError] = useState("");
  const [quotaWaste, setQuotaWaste] = useState<QuotaWasteResponse | null>(null);
  const [quotaWasteError, setQuotaWasteError] = useState("");
  const [quotaWasteDays, setQuotaWasteDays] = useState(30);
  const [models, setModels] = useState<ModelDescriptor[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const version = useRef(0);

  const quotaRequest = useRef<AbortController | null>(null);
  useEffect(() => () => quotaRequest.current?.abort(), []);
  const pending = useRef(false);
  const refresh = useCallback(
    async (background = false) => {
      if (background && pending.current) return;
      pending.current = true;
      const current = ++version.current;
      quotaRequest.current?.abort();
      quotaRequest.current = null;
      setLoading(true);
      setError("");
      try {
        if (view === "accounts" && passport?.kind === "operator") {
          const [summary, roster] = await Promise.all([
            loadPoolStats(),
            loadAdminAccounts().then(accounts => ({accounts, error: ""})).catch(() => ({
              accounts: null, error: "Could not load account controls. Refresh to try again.",
            })),
          ]);
          if (current !== version.current) return;
          setStats(summary);
          setAdminAccounts(roster.accounts);
          setError(roster.error);
        } else if (view === "pulse") {
          const result = await loadPoolStats();
          if (current === version.current) setStats(result);
        } else if (view === "models" || view === "setup") {
          const result = await loadModelCatalog(view === "setup" || passport?.kind === "guest");
          if (current === version.current) setModels(result.models);
        } else if (view === "insights") {
          const [summary, history, failures] = await Promise.all([
            loadPoolStats(),
            loadSignalAnalytics(),
            loadFailureInsights(168, 100)
              .then((value) => ({ value, error: "" }))
              .catch((cause) => ({
                value: null,
                error: cause instanceof Error ? cause.message : "Unable to load failures",
              })),
          ]);
          if (current !== version.current) return;
          setStats(summary);
          setSignal(history);
          setFailureInsights(failures.value);
          setFailureInsightsError(failures.error);
        } else if (view === "quota-waste" && passport?.kind === "operator") {
          quotaRequest.current = new AbortController();
          const result = await loadQuotaWaste(quotaWasteDays, quotaRequest.current.signal);
          if (current !== version.current) return;
          setQuotaWaste(result);
          setQuotaWasteError("");
        }
      } catch (cause) {
        if (current !== version.current) return;
        const message = cause instanceof Error ? cause.message : "Unable to refresh pool data. Try again.";
        if (view === "accounts") setAdminAccounts(null);
        if (view === "quota-waste") {
          setQuotaWaste(null);
          setQuotaWasteError(message);
        } else setError(message);
      } finally {
        if (current === version.current) {
          pending.current = false;
          setLoading(false);
        }
      }
    },
    [passport, view, quotaWasteDays],
  );

  const clear = () => {
    version.current++;
    quotaRequest.current?.abort();
    pending.current = false;
    setLoading(false);
    setError("");
    setStats(null);
    setAdminAccounts(null);
    setSignal(null);
    setFailureInsights(null);
    setFailureInsightsError("");
    setQuotaWaste(null);
    setQuotaWasteError("");
    setModels([]);
  };

  return {
    stats,
    adminAccounts: passport?.kind === "operator" && view === "accounts" ? adminAccounts : null,
    signal,
    failureInsights,
    failureInsightsError,
    quotaWaste,
    quotaWasteError,
    quotaWasteDays,
    setQuotaWasteDays,
    models,
    loading,
    error,
    refresh,
    clear,
  };
}
