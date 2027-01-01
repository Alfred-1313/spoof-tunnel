"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { getBasePath } from "@/lib/basepath";

type Tunnel = { id: number; name: string; mode: string };
type Link = {
  id: number;
  instance_id: number;
  interface: string;
  role: string;
  address: string;
  peer_ip: string;
  active: boolean;
  handshake_age_seconds: number | null;
  received_bytes: number;
  sent_bytes: number;
};
type Port = { id: number; link_id: number; public_ip: string; public_port: number; target_port: number };

const fieldStyle = { display: "block", color: "var(--text-secondary)", fontSize: 13, marginBottom: 6 } as const;
const cardStyle = { display: "flex", flexDirection: "column", gap: 14 } as const;

function Field({ label, value, onChange, type = "text", placeholder = "" }: {
  label: string; value: string; onChange: (value: string) => void; type?: string; placeholder?: string;
}) {
  return <label><span style={fieldStyle}>{label}</span><input className="input" type={type} value={value}
    placeholder={placeholder} onChange={(event) => onChange(event.target.value)} /></label>;
}

function SelectTunnel({ label, tunnels, value, onChange }: {
  label: string; tunnels: Tunnel[]; value: string; onChange: (value: string) => void;
}) {
  return <label><span style={fieldStyle}>{label}</span><select className="input" value={value}
    onChange={(event) => onChange(event.target.value)}>
    <option value="">Select a tunnel</option>
    {tunnels.map((tunnel) => <option key={tunnel.id} value={tunnel.id}>{tunnel.name}</option>)}
  </select></label>;
}

export default function WireGuardPage() {
  const [tunnels, setTunnels] = useState<Tunnel[]>([]);
  const [links, setLinks] = useState<Link[]>([]);
  const [ports, setPorts] = useState<Port[]>([]);
  const [installed, setInstalled] = useState(false);
  const [remoteTunnel, setRemoteTunnel] = useState("");
  const [localTunnel, setLocalTunnel] = useState("");
  const [serverInterface, setServerInterface] = useState("wg0");
  const [clientInterface, setClientInterface] = useState("wg0");
  const [serverAddress, setServerAddress] = useState("10.7.0.1/24");
  const [clientAddress, setClientAddress] = useState("10.7.0.2/24");
  const [listenPort, setListenPort] = useState("51820");
  const [pairLink, setPairLink] = useState("");
  const [offerLink, setOfferLink] = useState("");
  const [portLink, setPortLink] = useState("");
  const [publicPort, setPublicPort] = useState("");
  const [targetPort, setTargetPort] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const refresh = async () => {
    try {
      const [instances, status] = await Promise.all([api.listInstances(), api.wireGuardLinks()]);
      setTunnels(instances);
      setLinks(status.links || []);
      setPorts(status.ports || []);
      setInstalled(status.installed);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load WireGuard status");
    }
  };

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, []);

  const perform = async (action: () => Promise<string>) => {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      setMessage(await action());
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Request failed");
    } finally {
      setBusy(false);
    }
  };

  const createOffer = () => perform(async () => {
    if (!remoteTunnel) throw new Error("Select a Remote Spoof tunnel");
    const result = await api.wireGuardOffer({
      instance_id: Number(remoteTunnel), interface: serverInterface,
      server_address: serverAddress, client_address: clientAddress,
      listen_port: Number(listenPort),
    });
    const fragment = new URLSearchParams({
      wgpair: `${result.offer_id}.${result.pairing_code}`,
      client: clientAddress,
      interface: serverInterface,
    });
    setOfferLink(`${window.location.origin}${getBasePath()}/#${fragment.toString()}`);
    return "Pairing link ready. Copy it to the Iran panel within 10 minutes.";
  });

  const connect = () => perform(async () => {
    if (!localTunnel) throw new Error("Select a Local Spoof tunnel");
    let remoteURL: URL;
    try { remoteURL = new URL(pairLink.trim()); } catch { throw new Error("Enter the pairing link from the remote panel"); }
    const values = new URLSearchParams(remoteURL.hash.slice(1));
    const match = /^([a-f0-9]{24})\.([a-f0-9]{40})$/i.exec(values.get("wgpair") || "");
    if (!match) throw new Error("Invalid or incomplete pairing link");
    const interfaceName = values.get("interface") || clientInterface;
    const address = values.get("client") || clientAddress;
    await api.wireGuardConnect({
      instance_id: Number(localTunnel), interface: interfaceName, address,
      remote_panel_url: `${remoteURL.origin}${remoteURL.pathname}`,
      offer_id: match[1], pairing_code: match[2],
    });
    setClientInterface(interfaceName);
    setClientAddress(address);
    setPairLink("");
    return `WireGuard ${interfaceName} paired. Check the handshake below.`;
  });

  const addPort = () => perform(async () => {
    if (!portLink) throw new Error("Select a paired WireGuard interface");
    if (!publicPort) throw new Error("Enter a public TCP port");
    await api.wireGuardAddPort({
      link_id: Number(portLink), public_port: Number(publicPort),
      target_port: targetPort ? Number(targetPort) : Number(publicPort),
    });
    setPublicPort("");
    setTargetPort("");
    return "TCP port enabled and saved for the next reboot.";
  });

  const removePort = (id: number) => perform(async () => {
    await api.wireGuardRemovePort(id);
    return "TCP port removed.";
  });

  const copyOffer = async () => {
    try { await navigator.clipboard.writeText(offerLink); setMessage("Pairing link copied."); }
    catch { setError("Clipboard unavailable. Select and copy the link manually."); }
  };

  const localLinks = links.filter((link) => link.role === "client");
  return <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
    <div><h1 style={{ fontSize: 28, fontWeight: 700 }}>WireGuard</h1>
      <p style={{ color: "var(--text-secondary)", marginTop: 6 }}>
        Pair WireGuard over an existing Spoof tunnel. Each server keeps its own private key.
      </p>
    </div>

    {!installed && <div className="glass-card" style={{ color: "var(--danger)" }}>
      WireGuard tools are missing on this server. Rerun the panel installer here.
    </div>}
    {error && <div className="glass-card" role="alert" style={{ color: "var(--danger)" }}>{error}</div>}
    {message && <div className="glass-card" role="status" style={{ color: "var(--success)" }}>{message}</div>}

    <div className="responsive-grid" style={{ gap: 20 }}>
      <section className="glass-card" style={cardStyle}>
        <h2 style={{ fontSize: 18, fontWeight: 600 }}>1. Outside server</h2>
        <p style={{ color: "var(--text-secondary)", fontSize: 13 }}>Create a pairing link for a Remote Spoof tunnel.</p>
        <SelectTunnel label="Remote Spoof tunnel" tunnels={tunnels.filter((t) => t.mode === "remote")}
          value={remoteTunnel} onChange={setRemoteTunnel} />
        <Field label="WireGuard interface" value={serverInterface} onChange={setServerInterface} />
        <Field label="Outside WireGuard address" value={serverAddress} onChange={setServerAddress} />
        <Field label="Iran WireGuard address" value={clientAddress} onChange={setClientAddress} />
        <Field label="WireGuard UDP port" value={listenPort} onChange={setListenPort} type="number" />
        <button className="btn btn-primary" disabled={busy || !installed} onClick={createOffer}>Create pairing link</button>
        {offerLink && <div><span style={fieldStyle}>One-time pairing link</span>
          <input className="input" readOnly value={offerLink} onFocus={(event) => event.target.select()} />
          <button className="btn btn-ghost" style={{ marginTop: 8 }} onClick={copyOffer}>Copy link</button>
        </div>}
      </section>

      <section className="glass-card" style={cardStyle}>
        <h2 style={{ fontSize: 18, fontWeight: 600 }}>2. Iran server</h2>
        <p style={{ color: "var(--text-secondary)", fontSize: 13 }}>
          Paste the link from the outside panel. No WireGuard config file needs to be moved.
        </p>
        <SelectTunnel label="Local Spoof tunnel" tunnels={tunnels.filter((t) => t.mode === "local")}
          value={localTunnel} onChange={setLocalTunnel} />
        <Field label="Pairing link" value={pairLink} onChange={setPairLink} placeholder="http://outside-panel/.../#wgpair=..." />
        <button className="btn btn-primary" disabled={busy || !installed} onClick={connect}>Pair and start WireGuard</button>
      </section>
    </div>

    <section className="glass-card" style={cardStyle}>
      <h2 style={{ fontSize: 18, fontWeight: 600 }}>Connections</h2>
      {links.length === 0 && <p style={{ color: "var(--text-secondary)" }}>No WireGuard connections yet.</p>}
      {links.map((link) => <div key={link.id} style={{ borderTop: "1px solid var(--border)", paddingTop: 12 }}>
        <strong>{link.interface}</strong> · {link.role} · {link.address} → {link.peer_ip}
        <div style={{ color: link.active ? "var(--success)" : "var(--danger)", fontSize: 13, marginTop: 4 }}>
          {link.active ? "Interface active" : "Interface stopped"} · Handshake {link.handshake_age_seconds == null ? "not yet" : `${link.handshake_age_seconds}s ago`}
          {" · "}Received {link.received_bytes} B · Sent {link.sent_bytes} B
        </div>
      </div>)}
    </section>

    <section className="glass-card" style={cardStyle}>
      <h2 style={{ fontSize: 18, fontWeight: 600 }}>3. Public TCP ports on Iran</h2>
      <p style={{ color: "var(--text-secondary)", fontSize: 13 }}>
        Example: public port 55936 forwards through WireGuard to Xray on the outside server.
      </p>
      <label><span style={fieldStyle}>WireGuard connection</span><select className="input" value={portLink}
        onChange={(event) => setPortLink(event.target.value)}>
        <option value="">Select a connection</option>
        {localLinks.map((link) => <option key={link.id} value={link.id}>{link.interface} → {link.peer_ip}</option>)}
      </select></label>
      <div className="responsive-grid" style={{ gap: 12 }}>
        <Field label="Public TCP port" value={publicPort} onChange={setPublicPort} type="number" />
        <Field label="Outside TCP port (same by default)" value={targetPort} onChange={setTargetPort} type="number" />
      </div>
      <button className="btn btn-primary" disabled={busy || !installed} onClick={addPort}>Add port</button>
      {ports.map((port) => <div key={port.id} style={{ display: "flex", justifyContent: "space-between", gap: 12, alignItems: "center", borderTop: "1px solid var(--border)", paddingTop: 12 }}>
        <span>{port.public_ip}:{port.public_port} → {links.find((link) => link.id === port.link_id)?.peer_ip}:{port.target_port}</span>
        <button className="btn btn-ghost" disabled={busy} onClick={() => removePort(port.id)}>Remove</button>
      </div>)}
    </section>
  </div>;
}
