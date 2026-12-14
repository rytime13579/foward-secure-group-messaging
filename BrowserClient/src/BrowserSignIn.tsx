import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { BrowserAuthError, cancelLogin, decideLogin, enrollBrowser, exchangeLogin, getSession, listDevices, listLoginRequests } from "./chat/browserAuth";
import type { BrowserSession, LoginRequest, PendingLogin } from "./chat/browserAuth";
import { authorizeHistory, rootHistorySetup, setUpRootHistory } from "./chat/approvedHistory";

export function PendingSignIn({ initial, onFinished, onCancel }: {
  initial: PendingLogin;
  onFinished: (session: BrowserSession) => void;
  onCancel: () => void;
}) {
  const [pending, setPending] = useState(initial);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const acting = useRef(false);

  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    async function refresh(): Promise<boolean> {
      try {
        if (acting.current) return true;
        const current = await getSession();
        if (!active || acting.current) return active;
        const next = current.pending_login;
        if (next && next.request_id !== initial.request_id) {
          setPending({ ...initial, state: "unavailable" });
          return false;
        }
        if (next) setPending(next);
        if (next && next.state !== "approved") {
          setError("");
          return next.state === "pending";
        }
        if (!next && !current.device_id) {
          setPending({ ...initial, state: "unavailable" });
          return false;
        }
        acting.current = true;
        setBusy(true);
        try {
          const bound = next ? await exchangeLogin(current, next) : await enrollBrowser(current);
          if (active) onFinished(bound);
          return false;
        } finally {
          acting.current = false;
          if (active) setBusy(false);
        }
      } catch (problem) {
        if (!active) return false;
        if (problem instanceof BrowserAuthError && [401, 410].includes(problem.status)) {
          setPending({ ...initial, state: "expired" });
          setError("");
          return false;
        } else {
          setError(problem instanceof Error ? problem.message : "Could not check sign-in.");
          return true;
        }
      }
    }
    function poll() {
      void refresh().then((again) => {
        if (active && again) timer = window.setTimeout(poll, 1_000);
      });
    }
    poll();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [initial, onFinished]);

  async function cancel() {
    if (acting.current) return;
    acting.current = true;
    setBusy(true);
    try {
      await cancelLogin(initial.request_id);
      onCancel();
    } catch (problem) {
      if (problem instanceof BrowserAuthError && [401, 404].includes(problem.status)) onCancel();
      else setError(problem instanceof Error ? problem.message : "Could not cancel sign-in.");
    } finally {
      acting.current = false;
      setBusy(false);
    }
  }

  const messages = {
    pending: "Enter this code on your root device to approve this browser.",
    approved: "Finishing sign-in…",
    denied: "Sign-in denied.",
    expired: "Sign-in request expired.",
    unavailable: "This sign-in request is unavailable.",
  };
  return (
    <main className="sign-in">
      <h1>{pending.state === "pending" ? "Check " + pending.root_label : "Browser sign-in"}</h1>
      <p role="status">{messages[pending.state]}</p>
      {pending.state === "pending" && <p>Sign-in code <strong>{pending.code}</strong></p>}
      {error && <p role="alert">{error}</p>}
      <button type="button" disabled={busy} onClick={() => void cancel()}>
        {pending.state === "pending" || pending.state === "approved" ? "Cancel sign-in" : "Back to sign-in"}
      </button>
    </main>
  );
}

export function BrowserSignInRequests({ account, deviceId, update, settings }: {
  account: string; deviceId: string; update: number; settings: boolean;
}) {
  const [items, setItems] = useState<LoginRequest[]>([]);
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [setup, setSetup] = useState<Awaited<ReturnType<typeof rootHistorySetup>>>();

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const requests = await listLoginRequests(controller.signal);
      if (controller.signal.aborted) return;
      setItems(requests);
      if (requests.some((item) => item.history_recipient_key) || (settings && (await listDevices())
        .some((device) => device.device_id === deviceId && device.is_root && !device.revoked))) {
        const status = await rootHistorySetup(account, deviceId);
        if (!controller.signal.aborted) setSetup(status);
      }
    })().catch(() => {});
    return () => controller.abort();
  }, [account, deviceId, update, refresh, settings]);

  async function decide(item: LoginRequest, decision: "approve" | "deny", code?: string) {
    setBusy(item.request_id);
    setError("");
    try {
      const history = decision === "approve" && item.history_recipient_key
        ? await authorizeHistory(account, deviceId, item.request_id, item.history_recipient_key) : undefined;
      await decideLogin(deviceId, item, decision, code, history);
      setItems((current) => current.filter(({ request_id }) => request_id !== item.request_id));
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not decide sign-in.");
    } finally {
      setBusy(undefined);
      setRefresh((value) => value + 1);
    }
  }

  function approve(event: FormEvent<HTMLFormElement>, item: LoginRequest) {
    event.preventDefault();
    const code = String(new FormData(event.currentTarget).get("code"));
    void decide(item, "approve", code);
  }

  async function configure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const passphrase = new FormData(form).get("history-backup-passphrase");
    form.reset();
    setBusy("setup");
    setError("");
    try {
      await setUpRootHistory(account, deviceId, typeof passphrase === "string" ? passphrase : undefined);
      setSetup("ready");
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not set up automatic history transfer.");
      setRefresh((value) => value + 1);
    } finally {
      setBusy(undefined);
    }
  }

  const setupNeeded = setup === "unlock" || setup === "no_backup";
  const setupVisible = setupNeeded && (settings || items.some((item) => item.history_recipient_key));
  if (items.length === 0 && !error && !setupVisible && !(settings && setup === "ready")) return null;
  return (
    <section className="people-panel" aria-label={items.length ? "Browser sign-in requests" : "Automatic history transfer"}>
      {error && <p role="alert">{error}</p>}
      {setupVisible && <form className="people-search" onSubmit={(event) => void configure(event)}>
        <h2>Set up automatic history transfer</h2>
        {setup === "unlock" ? <>
          <p>Unlock your backup once so this root browser can transfer it when you approve a new sign-in.</p>
          <label>History backup passphrase <input name="history-backup-passphrase" type="password" required autoComplete="off" /></label>
        </> : <p>This account has no personal history backup.</p>}
        <button disabled={busy !== undefined}>Enable automatic history transfer</button>
      </form>}
      {settings && setup === "ready" && <p>Automatic history transfer is set up on this browser.</p>}
      {items.map((item) => (
        <form className="people-search" key={item.request_id} onSubmit={(event) => approve(event, item)}>
          <h2>New browser sign-in</h2>
          <p>{item.browser_name ?? "Unknown browser"} on {item.os_name ?? "unknown OS"} ·{" "}
            <time dateTime={item.created_at}>{new Date(item.created_at).toLocaleString()}</time></p>
          <p>Approval signs this browser in to your account and authorizes it to join your groups.
            {item.history_recipient_key && " It also authorizes transfer of your encrypted personal history backup, if available."}</p>
          <label>Sign-in code <input name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} required autoComplete="off" /></label>
          <div className="actions">
            <button disabled={busy !== undefined || Boolean(item.history_recipient_key && setup !== "ready")}>Approve sign-in</button>
            <button type="button" disabled={busy !== undefined} onClick={() => void decide(item, "deny")}>Deny sign-in</button>
          </div>
        </form>
      ))}
    </section>
  );
}
