import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { approveGroupDevice, BrowserAuthError, designateRoot, labelDevice, listDevices, revokeDevice } from "./chat/browserAuth";
import type { BrowserDevice } from "./chat/browserAuth";

function deviceName(device: BrowserDevice): string {
  if (device.browser_name && device.os_name) return device.browser_name + " on " + device.os_name;
  return device.browser_name ?? device.os_name ?? "Browser device";
}

export function Devices({ deviceId, visible, sessionEnded }: {
  deviceId: string | null; visible: boolean; sessionEnded: () => void;
}) {
  const [devices, setDevices] = useState<BrowserDevice[]>();
  const [editing, setEditing] = useState<string>();
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");

  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (problem) {
      if (problem instanceof BrowserAuthError && problem.status === 401) sessionEnded();
      setError(problem instanceof Error ? problem.message : "Could not load or update devices.");
    } finally {
      setBusy(false);
    }
  }

  async function load() {
    const rows = await listDevices();
    rows.sort((first, second) => Number(second.device_id === deviceId) - Number(first.device_id === deviceId));
    setDevices(rows);
  }

  useEffect(() => {
    if (visible) void perform(load);
  }, [deviceId, visible]);

  const canApprove = deviceId !== null && devices?.some((row) =>
    row.device_id === deviceId && row.group_approved && !row.revoked);

  function save(event: FormEvent<HTMLFormElement>, id: string) {
    event.preventDefault();
    const label = String(new FormData(event.currentTarget).get("label"));
    void perform(async () => {
      const updated = await labelDevice(id, label);
      setDevices((rows) => rows?.map((row) => row.device_id === updated.device_id ? updated : row));
      setEditing(undefined);
    });
  }

  return (
    <section aria-labelledby="devices-heading" className="people-panel" aria-busy={busy}>
      <div className="people-heading">
        <h3 id="devices-heading">Devices</h3>
        <button type="button" disabled={busy} onClick={() => void perform(load)}>Refresh devices</button>
      </div>
      {error && <p role="alert">{error}</p>}
      {devices === undefined && busy && <p>Loading devices…</p>}
      {devices?.length === 0 && <p>No enrolled devices.</p>}
      {canApprove && !devices?.some((row) => row.is_root) && (
        <div>
          <p>Your root device approves new browser sign-ins. Set up a browser you can keep access to.</p>
          <button type="button" disabled={busy} onClick={() => void perform(async () => {
            if (deviceId === null) return;
            await designateRoot(deviceId);
            await load();
          })}>Set this browser as root device</button>
        </div>
      )}
      {Boolean(devices?.length) && (
        <ul className="people-list" aria-label="Devices">
          {devices?.map((device) => (
            <li key={device.device_id}>
              <div className="device-details">
                <strong>{deviceName(device)}</strong>
                {device.device_id === deviceId && <span className="people-state">Current device</span>}
                {device.is_root && <span className="people-state">Root device</span>}
                {device.revoked && <span className="people-state">Revoked</span>}
                {!device.revoked && <span className="people-state">
                  {device.group_approved ? "Approved for groups" : "Approval required"}
                </span>}
                {device.label && <div>{device.label}</div>}
                <code>{device.device_id}</code>
              </div>
              {!device.revoked && (editing === device.device_id ? (
                <form className="people-search" onSubmit={(event) => save(event, device.device_id)}>
                  <label>Device label <input name="label" defaultValue={device.label ?? ""} maxLength={64} disabled={busy} /></label>
                  <div className="actions">
                    <button disabled={busy}>Save label</button>
                    <button type="button" disabled={busy} onClick={() => setEditing(undefined)}>Cancel</button>
                  </div>
                </form>
              ) : (
                <div className="actions">
                  <button type="button" disabled={busy} onClick={() => setEditing(device.device_id)}>{device.label ? "Edit label" : "Add label"}</button>
                  {canApprove && !device.group_approved && (
                    <button type="button" disabled={busy} onClick={() => void perform(async () => {
                      const approved = await approveGroupDevice(deviceId, device.device_id);
                      setDevices((rows) => rows?.map((row) => row.device_id === approved.device_id ? approved : row));
                    })}>Approve for groups</button>
                  )}
                  {(canApprove || device.device_id === deviceId) && <button type="button" disabled={busy} onClick={() => void perform(async () => {
                    await revokeDevice(device.device_id);
                    if (device.device_id === deviceId) sessionEnded();
                    else await load();
                  })}>Revoke</button>}
                </div>
              ))}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
