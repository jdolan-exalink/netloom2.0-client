import { ArrowLeft, Fingerprint, Loader2, ShieldAlert, ChevronDown } from "lucide-react";
import { useMemo, useState } from "react";
import { Button, Card, Divider, Field, PasswordInput, Row, ScreenHeader, Segmented, TextInput, Toggle, IconButton, cx, inputCls } from "../components/ui";
import { useApp } from "../lib/app";
import type { Profile, TlsMode } from "../lib/types";

const newId = () => (crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-0000-4000-8000-000000000000`);

function blank(): Profile {
  return {
    id: newId(),
    name: "",
    base_url: "",
    username: "",
    device_name: "",
    tls: { mode: "verify" },
    allow_plain_http: false,
    routing: { full_tunnel: false, allowed_ips_override: [], lan_exclude: [], auto_lan_exclude: true },
    wg_port_override: null,
    mtu_override: null,
    auth_method: "auto",
    mesh: true,
    mesh_listen_port: 51821,
  };
}

const splitList = (s: string) =>
  s
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean);

const CIDR = /^(\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?|[0-9a-f:]+(\/\d{1,3})?)$/i;

export function EditNode({ id }: { id: string | null }) {
  const { snap, run, go, be, toast } = useApp();
  const existing = snap.profiles.find((p) => p.id === id) ?? null;
  const [p, setP] = useState<Profile>(() => (existing ? structuredClone(existing) : blank()));
  const [password, setPassword] = useState("");
  const [lan, setLan] = useState((existing?.routing.lan_exclude ?? []).join(", "));
  const [override, setOverride] = useState((existing?.routing.allowed_ips_override ?? []).join(", "));
  const [advanced, setAdvanced] = useState(!!existing && (existing.routing.allowed_ips_override.length > 0 || existing.wg_port_override != null || existing.mtu_override != null));
  const [mtuText, setMtuText] = useState(existing?.mtu_override != null ? String(existing.mtu_override) : "");
  const [probing, setProbing] = useState(false);
  const [saving, setSaving] = useState(false);

  const set = <K extends keyof Profile>(k: K, v: Profile[K]) => setP((x) => ({ ...x, [k]: v }));
  const setRouting = (patch: Partial<Profile["routing"]>) => setP((x) => ({ ...x, routing: { ...x.routing, ...patch } }));

  const errors = useMemo(() => {
    const e: Record<string, string> = {};
    const bad = (list: string) => splitList(list).filter((x) => !CIDR.test(x));
    if (bad(lan).length) e.lan = `No son redes válidas: ${bad(lan).join(", ")}`;
    if (p.mtu_override != null && (p.mtu_override < 576 || p.mtu_override > 1500)) e.mtu = "Entre 576 y 1500.";
    if (!(p.mesh_listen_port >= 1024 && p.mesh_listen_port <= 65535)) e.meshPort = "Entre 1024 y 65535.";
    if (bad(override).length) e.override = `No son redes válidas: ${bad(override).join(", ")}`;
    if (p.tls.mode === "pinned" && p.tls.sha256.replace(/[^0-9a-f]/gi, "").length !== 64) e.fp = "La huella SHA-256 tiene 64 caracteres hexadecimales.";
    if (p.base_url.trim().startsWith("http://") && !p.allow_plain_http) e.url = "Con http:// la contraseña viaja sin cifrar. Activalo abajo para este nodo, o usá https://.";
    return e;
  }, [lan, override, p]);

  const tlsMode = p.tls.mode;
  const isHttp = p.base_url.trim().toLowerCase().startsWith("http://");
  const setTls = (mode: TlsMode["mode"]) =>
    set("tls", mode === "pinned" ? { mode, sha256: p.tls.mode === "pinned" ? p.tls.sha256 : "" } : ({ mode } as TlsMode));

  const probe = async () => {
    if (!p.base_url.trim()) return toast("Primero completá la URL del servidor.", "error");
    setProbing(true);
    try {
      const fp = await be.probeFingerprint(p.base_url.trim());
      set("tls", { mode: "pinned", sha256: fp });
      toast("Huella leída. Compará con la que te dio tu administrador.", "info");
    } catch (e) {
      toast((e as { message?: string }).message ?? String(e), "error");
    } finally {
      setProbing(false);
    }
  };

  const save = async () => {
    setSaving(true);
    const profile: Profile = {
      ...p,
      routing: { ...p.routing, lan_exclude: splitList(lan), allowed_ips_override: splitList(override) },
    };
    const ok = await run((b) => b.saveProfile(profile, password || null), existing ? "Cambios guardados" : "Nodo agregado");
    setSaving(false);
    if (ok) go({ name: "nodes" });
  };

  return (
    <div className="flex h-full flex-col">
      <ScreenHeader
        title={existing ? "Editar nodo" : "Nuevo nodo"}
        subtitle={existing ? existing.name : "Servidor NETLoom"}
        left={
          <IconButton label="Volver" onClick={() => go({ name: "nodes" })}>
            <ArrowLeft size={19} />
          </IconButton>
        }
      />
      <div className="flex-1 space-y-5 overflow-y-auto px-5 pb-28">
        <section className="space-y-4">
          <Field label="Nombre">
            <TextInput value={p.name} onChange={(e) => set("name", e.target.value)} placeholder="Oficina Central" autoFocus={!existing} />
          </Field>
          <Field label="Servidor (URL)" error={errors.url} hint="Ejemplo: https://vpn.empresa.com:7772">
            <TextInput value={p.base_url} onChange={(e) => set("base_url", e.target.value)} placeholder="https://vpn.empresa.com:7772" spellCheck={false} className="font-mono text-[13px]" />
          </Field>
          {isHttp && (
            <Card className="overflow-hidden">
              <Row
                title="Permitir HTTP sin cifrar"
                desc="Para servidores que todavía no tienen https. La contraseña y el token viajan en texto plano: cuando el servidor tenga https, pasá a https:// con «Huella fijada»."
                control={<Toggle label="Permitir HTTP sin cifrar" checked={p.allow_plain_http} onChange={(v) => set("allow_plain_http", v)} />}
              />
            </Card>
          )}
          {!isHttp && (
          <Field label="Verificación del certificado">
            <Segmented
              value={tlsMode}
              onChange={setTls}
              options={[
                { value: "verify", label: "Normal" },
                { value: "pinned", label: "Huella fijada" },
                { value: "insecure", label: "Sin verificar", tone: "danger" },
              ]}
            />
          </Field>
          )}
          {!isHttp && p.tls.mode === "verify" && <p className="-mt-2 px-1 text-[11px] text-slate-500">Para servidores con un certificado emitido por una autoridad reconocida.</p>}
          {!isHttp && p.tls.mode === "pinned" && (
            <Field label="Huella SHA-256" error={errors.fp} hint="Para certificados propios. Solo se acepta el certificado con esta huella.">
              <div className="flex gap-2">
                <textarea
                  value={p.tls.sha256}
                  onChange={(e) => set("tls", { mode: "pinned", sha256: e.target.value })}
                  rows={2}
                  spellCheck={false}
                  placeholder="AB:CD:EF:…"
                  className={cx(inputCls, "resize-none py-2 font-mono text-[11px] leading-relaxed")}
                />
                <button
                  type="button"
                  onClick={probe}
                  disabled={probing}
                  title="Leer la huella del servidor"
                  className="grid w-12 shrink-0 place-items-center rounded-xl bg-cyan-500/10 text-cyan-600 transition-colors hover:bg-cyan-500/20 dark:text-cyan-400"
                >
                  {probing ? <Loader2 size={18} className="animate-spin" /> : <Fingerprint size={20} />}
                </button>
              </div>
            </Field>
          )}
          {!isHttp && p.tls.mode === "insecure" && (
            <div className="flex gap-2.5 rounded-2xl bg-red-500/10 p-3 text-[11px] leading-snug text-red-700 dark:text-red-300">
              <ShieldAlert size={16} className="mt-px shrink-0" />
              Cualquiera en tu red podría hacerse pasar por el servidor y ver tu contraseña. Usalo solo para pruebas; preferí «Huella fijada».
            </div>
          )}
        </section>

        <section className="space-y-4">
          <Field label="Usuario">
            <TextInput value={p.username} onChange={(e) => set("username", e.target.value)} placeholder="usuario o DOMINIO\usuario" autoComplete="username" spellCheck={false} />
          </Field>
          <Field
            label="Tipo de cuenta"
            hint={
              p.auth_method === "auto"
                ? "El servidor prueba Active Directory y, si no, sus usuarios locales."
                : p.auth_method === "ad"
                  ? "Solo cuentas del dominio (Active Directory)."
                  : "Solo usuarios creados en el panel de NETLoom."
            }
          >
            <Segmented
              value={p.auth_method}
              onChange={(v) => set("auth_method", v)}
              options={[
                { value: "auto", label: "Automático" },
                { value: "ad", label: "Dominio (AD)" },
                { value: "local", label: "Local" },
              ]}
            />
          </Field>
          <Field
            label="Contraseña"
            hint={
              existing?.has_password
                ? "Guardada en el almacén seguro del sistema. Dejala vacía para mantenerla."
                : "Se guarda cifrada en el almacén seguro del sistema, nunca en archivos."
            }
          >
            <PasswordInput value={password} onChange={(e) => setPassword(e.target.value)} placeholder={existing?.has_password ? "••••••••" : ""} autoComplete="new-password" />
          </Field>
        </section>

        <section>
          <p className="mb-2 px-1 text-xs font-semibold text-slate-600 dark:text-slate-400">Rutas</p>
          <Card className="overflow-hidden">
            <Row
              title="Túnel completo"
              desc="Envía todo el tráfico de internet por la VPN."
              control={<Toggle label="Túnel completo" checked={p.routing.full_tunnel} onChange={(v) => setRouting({ full_tunnel: v })} />}
            />
            <Divider />
            <Row
              title="Proteger la red local"
              desc="Si una red de la VPN coincide con la de tu casa u oficina, se deja afuera para no perder la impresora ni el router."
              control={<Toggle label="Proteger la red local" checked={p.routing.auto_lan_exclude} onChange={(v) => setRouting({ auto_lan_exclude: v })} />}
            />
          </Card>
          <div className="mt-4">
            <Field label="Redes a excluir siempre" error={errors.lan} hint="Separadas por coma. Ej: 192.168.1.0/24">
              <TextInput value={lan} onChange={(e) => setLan(e.target.value)} placeholder="192.168.1.0/24" spellCheck={false} className="font-mono text-[13px]" />
            </Field>
          </div>
        </section>

        <section>
          <p className="mb-2 px-1 text-xs font-semibold text-slate-600 dark:text-slate-400">Mesh</p>
          <Card className="overflow-hidden">
            <Row
              title="Conexiones directas entre equipos"
              desc="Si el servidor tiene el mesh activo, el tráfico con otros equipos va directo en vez de pasar por el servidor. Si no se puede, sigue por el servidor sin cortarse."
              control={<Toggle label="Conexiones directas entre equipos" checked={p.mesh} onChange={(v) => set("mesh", v)} />}
            />
          </Card>
        </section>

        <section>
          <button type="button" onClick={() => setAdvanced(!advanced)} className="flex w-full items-center justify-between px-1 text-xs font-semibold text-slate-600 dark:text-slate-400">
            Opciones avanzadas
            <ChevronDown size={15} className={cx("transition-transform", advanced && "rotate-180")} />
          </button>
          {advanced && (
            <div className="mt-4 space-y-4 animate-fade-up">
              <Field label="Reemplazar AllowedIPs" error={errors.override} hint="Ignora las redes que manda el servidor. Vacío = usar las del servidor.">
                <TextInput value={override} onChange={(e) => setOverride(e.target.value)} placeholder="100.79.0.0/16, 10.20.0.0/16" spellCheck={false} className="font-mono text-[13px]" />
              </Field>
              <Field
                label="MTU del túnel"
                error={errors.mtu}
                hint="Vacío = el que mande el servidor, o 1380. Si la VPN conecta pero algunas apps se cuelgan (AS400/5250, RDP, carpetas compartidas), probá 1280."
              >
                <TextInput
                  inputMode="numeric"
                  value={mtuText}
                  onChange={(e) => {
                    const t = e.target.value.replace(/\D/g, "").slice(0, 4);
                    setMtuText(t);
                    set("mtu_override", t ? parseInt(t, 10) : null);
                  }}
                  placeholder="automático (1380)"
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Puerto WireGuard">
                  <TextInput
                    inputMode="numeric"
                    value={p.wg_port_override ?? ""}
                    onChange={(e) => {
                      const n = parseInt(e.target.value.replace(/\D/g, ""), 10);
                      set("wg_port_override", Number.isFinite(n) && n > 0 && n < 65536 ? n : null);
                    }}
                    placeholder="del servidor"
                  />
                </Field>
                <Field label="Nombre del equipo">
                  <TextInput value={p.device_name} onChange={(e) => set("device_name", e.target.value)} placeholder="automático" />
                </Field>
              </div>
              {p.mesh && (
                <Field label="Puerto local del mesh (UDP)" error={errors.meshPort} hint="Los otros equipos se conectan directo a este puerto. Cambialo solo si 51821 está ocupado.">
                  <TextInput
                    inputMode="numeric"
                    value={p.mesh_listen_port || ""}
                    onChange={(e) => {
                      const n = parseInt(e.target.value.replace(/\D/g, "").slice(0, 5), 10);
                      set("mesh_listen_port", Number.isFinite(n) ? n : 0);
                    }}
                    placeholder="51821"
                  />
                </Field>
              )}
            </div>
          )}
        </section>
      </div>
      <div className="absolute inset-x-0 bottom-0 bg-gradient-to-t from-slate-50 via-slate-50/95 to-transparent px-5 pb-3 pt-6 dark:from-ink dark:via-ink/95">
        <Button className="w-full" onClick={save} disabled={saving || Object.keys(errors).length > 0}>
          {saving && <Loader2 size={15} className="animate-spin" />}
          {existing ? "Guardar cambios" : "Agregar nodo"}
        </Button>
      </div>
    </div>
  );
}
