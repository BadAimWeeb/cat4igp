import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  Button,
  Paper,
  Table,
  TableContainer,
  TableHead,
  TableBody,
  TableRow,
  TableCell,
  TextField,
} from "@mui/material";
import { request, RequestError } from "../api/request";
import { meshGroups, type Inventory, type MeshGroup } from "../api/inventory";
import { ActionMenu, IconAction } from "../components/Controls";
import { NumberField } from "../components/NumberField";

export function Invites({
  invites,
  meshName,
  disabled,
  confirmed,
}: {
  invites: Inventory["invites"];
  meshName: (id: number | null, group?: MeshGroup | null) => string;
  disabled: boolean;
  confirmed: (payload: object, label: string, warning: string) => void;
}) {
  return (
    <>
      <TableContainer>
        <Table>
          <caption className="sr-only">Invite metadata</caption>
          <TableHead>
            <TableRow>
              <TableCell scope="col">Invite</TableCell>
              <TableCell scope="col">Mesh</TableCell>
              <TableCell scope="col">Uses / limit</TableCell>
              <TableCell scope="col">Created</TableCell>
              <TableCell scope="col">Expires</TableCell>
              <TableCell scope="col">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {invites.map((i) => (
              <TableRow key={i.id}>
                <TableCell component="th" scope="row">
                  #{i.id}
                </TableCell>
                <TableCell>{meshName(i.mesh_id, i.group)}</TableCell>
                <TableCell>
                  {i.used_count} / {i.max_uses || "Unlimited"}
                </TableCell>
                <TableCell>{i.created_at}</TableCell>
                <TableCell>{i.expires_at ?? "No expiry"}</TableCell>
                <TableCell>
                  <ActionMenu
                    label={`Actions for invite #${i.id}`}
                    disabled={disabled}
                    items={[
                      {
                        label: `Invalidate invite #${i.id}…`,
                        icon: "delete",
                        onClick: () =>
                          confirmed(
                            { action: "invalidate_invite", id: i.id },
                            `Permanently invalidate invite #${i.id}`,
                            "Prevents future enrollment with this invite and removes its recoverable code. Existing nodes are not revoked. This cannot be undone.",
                          ),
                      },
                    ]}
                  />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
      {!invites.length && <p className="empty">No invites created yet.</p>}
    </>
  );
}

export function CreateInvite({
  meshes,
  meshName,
  disabled,
  createInvite,
}: {
  meshes: Inventory["meshes"];
  meshName: (id: number | null, group?: MeshGroup | null) => string;
  disabled: boolean;
  createInvite: (event: FormEvent<HTMLFormElement>) => void;
}) {
  return (
    <Paper component="section" className="panel">
      <h2>Create invite</h2>
      <p className="muted">
        Share privately. Code stays in this tab’s memory only.
      </p>
      <form className="form-grid" onSubmit={createInvite}>
        <fieldset disabled={disabled}>
          <TextField
            label="Override initial mesh join"
            disabled={disabled}
            select
            defaultValue=""
            slotProps={{
              select: { native: true },
              inputLabel: { shrink: true },
            }}
            name="mesh"
          >
            <option value="">Use global default</option>
            {/* An A/B mesh join must name its group: one option per group (#3A, #3B). */}
            {meshes.flatMap((m) =>
              m.topology === "bipartite"
                ? meshGroups.map((g) => (
                    <option key={`${m.id}:${g}`} value={`${m.id}:${g}`}>
                      {meshName(m.id, g)}
                    </option>
                  ))
                : [<option key={m.id} value={m.id}>{meshName(m.id)}</option>],
            )}
          </TextField>
          <NumberField
            size="small"
            label="Maximum uses (0 = unlimited)"
            disabled={disabled}
            name="max"
            min={0}
            max={Number.MAX_SAFE_INTEGER}
            defaultValue={0}
          />
          <TextField
            label="Expires at (local time; blank = never)"
            disabled={disabled}
            name="expiry"
            type="datetime-local"
            slotProps={{ inputLabel: { shrink: true } }}
          />
          <Button variant="contained" type="submit">
            Create invite
          </Button>
        </fieldset>
      </form>
    </Paper>
  );
}

const bundleFilename = "cat4igp-enrollment.json";
const joinCommand = `cat4igp-client register-bundle --bundle ./${bundleFilename}`;

const bundleEnvelope = "cat4igp-bundle-v1";
const redeemPath = "/admin/enrollment-link/redeem";
type EncryptedBundle = { blob: string; key: string };
type PreparedLink = { url: string } | { encrypted: EncryptedBundle };

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/[+/=]/g, (char) =>
    char === "+" ? "-" : char === "/" ? "_" : "",
  );
}

async function encryptBundle(bundle: unknown): Promise<EncryptedBundle> {
  const encoder = new TextEncoder();
  const plaintext = encoder.encode(JSON.stringify(bundle));
  if (plaintext.length > 16 * 1024) throw new Error("Enrollment bundle is too large");
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt"],
  );
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: encoder.encode(bundleEnvelope),
        tagLength: 128,
      },
      key,
      plaintext,
    ),
  );
  const bytes = new Uint8Array(nonce.length + ciphertext.length);
  bytes.set(nonce);
  bytes.set(ciphertext, nonce.length);
  return {
    blob: `${bundleEnvelope}.${base64url(bytes)}`,
    key: base64url(new Uint8Array(await crypto.subtle.exportKey("raw", key))),
  };
}

function pasteUrl(value: FormDataEntryValue | null): URL | null {
  const text = String(value ?? "").trim();
  if (text.includes("#")) return null;
  try {
    const url = new URL(text);
    return url.protocol === "https:" && !url.username && !url.password ? url : null;
  } catch {
    return null;
  }
}

function EnrollmentLink({ prepared, failed }: {
  prepared: PreparedLink;
  failed: (error: unknown) => void;
}) {
  const [externalLink, setExternalLink] = useState("");
  const [urlError, setUrlError] = useState("");
  const [upload, setUpload] = useState("");
  const [uploading, setUploading] = useState(false);
  const copy = (text: string) => void navigator.clipboard.writeText(text).catch(failed);
  const url = "url" in prepared ? prepared.url : externalLink;
  const command = `cat4igp-client register-bundle --url '${url.replaceAll("'", "'\\''")}'`;

  async function uploadPaste(event: FormEvent<HTMLFormElement>, blob: string) {
    event.preventDefault();
    if (uploading) return;
    const target = pasteUrl(new FormData(event.currentTarget).get("upload_url"));
    if (!target) {
      setUpload("Enter an HTTPS upload URL without credentials or a fragment.");
      return;
    }
    setUpload("");
    setUploading(true);
    try {
      const result = await fetch(target, {
        method: "POST", body: blob, headers: { "Content-Type": "text/plain" },
        credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(15000),
      });
      await result.body?.cancel();
      if (!result.ok) throw new Error("Paste upload rejected");
      setUpload("Upload accepted. Enter the raw HTTPS URL from your paste service below.");
    } catch {
      setUpload("Could not confirm upload. Direct upload requires the paste service to allow CORS and the admin page to allow connections to it. The upload URL must not redirect. You can copy the ciphertext manually instead.");
    } finally {
      setUploading(false);
    }
  }

  return (
    <section aria-label="Encrypted enrollment link">
      {"encrypted" in prepared ? (
        <>
          <p>
            Upload only this encrypted text to a service that returns it unchanged
            at a raw HTTPS URL. Never give the service the finished enrollment link.
          </p>
          <TextField
            label="Encrypted bundle"
            value={prepared.encrypted.blob}
            fullWidth
            multiline
            maxRows={4}
            slotProps={{ htmlInput: { readOnly: true, spellCheck: false } }}
          />
          <IconAction
            label="Copy encrypted bundle"
            icon="copy"
            onClick={() => copy(prepared.encrypted.blob)}
          />
          <details>
            <summary>Upload to a paste service</summary>
            <p>
              Optional: send the encrypted text as a plain-text POST to an HTTPS
              endpoint that allows uploads from this page. Enter the raw paste URL
              yourself; the upload response is not used to create the link.
            </p>
            <form autoComplete="off" onSubmit={(event) => void uploadPaste(event, prepared.encrypted.blob)}>
              <TextField label="HTTPS upload URL" name="upload_url" type="url" required fullWidth margin="normal" />
              <Button type="submit" variant="outlined" disabled={uploading}>Upload encrypted bundle</Button>
              {upload && <p role="status">{upload}</p>}
            </form>
          </details>
          <form autoComplete="off" onSubmit={(event) => {
            event.preventDefault();
            const raw = pasteUrl(new FormData(event.currentTarget).get("raw_url"));
            if (!raw || raw.pathname === redeemPath) {
              setExternalLink("");
              setUrlError("Enter a raw HTTPS paste URL without credentials or a fragment (not a controller redemption URL).");
              return;
            }
            raw.hash = prepared.encrypted.key;
            setUrlError("");
            setExternalLink(raw.href);
          }}>
            <TextField label="Raw HTTPS paste URL" name="raw_url" type="url" required fullWidth margin="normal" />
            <Button type="submit" variant="outlined">Create paste link</Button>
            {urlError && <p role="alert">{urlError}</p>}
          </form>
        </>
      ) : (
        <p>The controller stores only the encrypted bundle. This link can be redeemed once and expires in 10 minutes.</p>
      )}
      {url && (
        <>
          <p>
            Share this link or command only through a secure channel. Its fragment
            (after #) contains the decryption key. Run the command on the joining node.
          </p>
          <TextField
            label="Enrollment link"
            value={url}
            fullWidth
            multiline
            autoComplete="off"
            margin="normal"
            slotProps={{ htmlInput: { readOnly: true, spellCheck: false } }}
          />
          <IconAction label="Copy enrollment link" icon="copy" onClick={() => copy(url)} />
          <TextField
            label="Link join command"
            value={command}
            fullWidth
            multiline
            autoComplete="off"
            margin="normal"
            slotProps={{ htmlInput: { readOnly: true, spellCheck: false } }}
          />
          <IconAction label="Copy link join command" icon="copy" onClick={() => copy(command)} />
        </>
      )}
    </section>
  );
}

function EnrollmentBundle({
  code,
  endpoints,
  failed,
}: {
  code: string;
  endpoints?: string[];
  failed: (error: unknown) => void;
}) {
  const active = useRef(false);
  const [preparing, setPreparing] = useState(false);
  const [link, setLink] = useState<PreparedLink>();
  const [error, setError] = useState("");
  const [editedEndpoints, setEditedEndpoints] = useState<string>();
  const canEncrypt = Boolean(globalThis.crypto?.subtle);
  const adminHttps = location.protocol === "https:";

  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);

  async function prepareBundle(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (preparing) return;
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const mode = submitter instanceof HTMLButtonElement ? submitter.value : "download";
    const endpoints = String(new FormData(event.currentTarget).get("endpoints"))
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (endpoints.length < 1 || endpoints.length > 16) {
      setError("Enter 1–16 TCP endpoints, one per line.");
      return;
    }
    setError("");
    if (mode !== "download") setLink(undefined);
    setPreparing(true);
    let fetchedBundle = false;
    try {
      const bundle = await request(
        "/admin/enrollment-bundle",
        JSON.stringify({ invitation_code: code, endpoints }),
      );
      if (!active.current) return;
      fetchedBundle = true;
      if (mode !== "download") {
        const encrypted = await encryptBundle(bundle);
        if (!active.current) return;
        if (mode === "paste") {
          setLink({ encrypted });
        } else {
          const result = (await request(
            "/admin/enrollment-link",
            JSON.stringify({ blob: encrypted.blob }),
          )) as { token?: unknown } | null;
          if (!active.current) return;
          const token = result?.token;
          if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
            throw new Error("Invalid controller link token");
          }
          const url = new URL(redeemPath, location.origin);
          url.hash = `${encrypted.key}.${token}`;
          setLink({ url: url.href });
        }
        return;
      }
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" }),
      );
      try {
        const link = document.createElement("a");
        link.href = url;
        link.download = bundleFilename;
        link.click();
      } finally {
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    } catch (cause) {
      if (!active.current) return;
      if (cause instanceof RequestError && cause.status === 401) {
        failed(cause);
      } else {
        setError(
          !fetchedBundle && cause instanceof RequestError && [400, 404, 409, 422].includes(cause.status)
            ? "Check that the invite is still usable and the endpoints use valid hosts and TCP ports. Each hostname can add two addresses to the bundle's limit of 16."
            : mode === "download"
              ? "Could not download the enrollment bundle. You can try again without creating another invite."
              : "Could not prepare an encrypted enrollment link. You can retry without creating another invite, or download the bundle.",
        );
      }
    } finally {
      if (active.current) setPreparing(false);
    }
  }

  return (
    <>
      <h3>Enrollment bundle</h3>
      <p>
        Enter the controller’s TCP addresses as reachable from the joining node,
        not the address of this admin page.
      </p>
      <form onSubmit={prepareBundle} autoComplete="off">
        <TextField
          required
          multiline
          fullWidth
          minRows={2}
          margin="normal"
          name="endpoints"
          value={editedEndpoints ?? endpoints?.join("\n") ?? ""}
          onChange={event => setEditedEndpoints(event.target.value)}
          label="Controller TCP endpoints"
          placeholder="mesh.example:443"
          helperText="One per line: hostname:port, IPv4:port, or [IPv6]:port. Edit the suggestions if the client needs a different address or forwarded port."
          spellCheck={false}
        />
        <div className="actions">
          <Button type="submit" value="download" variant="contained" disabled={preparing}>
            Download enrollment bundle
          </Button>
          <Button type="submit" value="hosted" variant="outlined" disabled={preparing || !adminHttps || !canEncrypt}>
            Create one-time enrollment link
          </Button>
          <Button type="submit" value="paste" variant="outlined" disabled={preparing || !canEncrypt}>
            Prepare encrypted paste
          </Button>
        </div>
        {preparing && <p role="status">Preparing enrollment bundle…</p>}
        {error && <p role="alert">{error}</p>}
      </form>
      {!canEncrypt ? (
        <p>Encrypted links require a browser with Web Crypto in a secure context.</p>
      ) : !adminHttps && (
        <p>Controller-hosted links require opening the admin page over HTTPS.</p>
      )}
      <p>
        The bundle contains the invite code and a private network key. Transfer
        it securely and delete it from both machines when no longer needed.
      </p>
      <p>
        On the joining node, run from the directory containing the downloaded
        file:
      </p>
      <TextField
        label="Join command"
        value={joinCommand}
        fullWidth
        multiline
        slotProps={{ htmlInput: { readOnly: true } }}
      />
      <IconAction
        label="Copy join command"
        icon="copy"
        onClick={() => {
          void navigator.clipboard.writeText(joinCommand).catch(failed);
        }}
      />
      {link && <EnrollmentLink prepared={link} failed={failed} />}
    </>
  );
}

export function InviteCode({
  code,
  endpoints,
  failed,
  dismiss,
}: {
  code: string;
  endpoints?: string[];
  failed: (error: unknown) => void;
  dismiss: () => void;
}) {
  return (
    <Paper
      component="section"
      className="panel secret"
      aria-labelledby="code-title"
    >
      <h2 id="code-title">Your new node invite code</h2>
      <p>
        Do not share this code publicly. Only send this code to secure channels
        as it can be used to join your mesh.
      </p>
      <TextField
        label="Invite code"
        slotProps={{
          htmlInput: {
            readOnly: true,
            onFocus: (e: React.FocusEvent<HTMLInputElement>) =>
              e.currentTarget.select(),
          },
        }}
        value={code}
        autoComplete="off"
        spellCheck={false}
      />
      <IconAction
        label="Copy invite code"
        icon="copy"
        onClick={() => {
          void navigator.clipboard.writeText(code).catch(failed);
        }}
      />
      <Button variant="outlined" onClick={dismiss}>
        Dismiss code
      </Button>
      <EnrollmentBundle key={code} code={code} endpoints={endpoints} failed={failed} />
    </Paper>
  );
}
