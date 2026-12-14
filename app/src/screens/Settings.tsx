import { ArrowLeft, ChevronRight, FileText, Info, LogOut, MonitorSmartphone, Power, RefreshCw, Zap } from "lucide-react";
import { Button, Card, Divider, IconButton, Row, ScreenHeader, Segmented, SectionLabel, Toggle } from "../components/ui";
import { useApp } from "../lib/app";
import type { Settings as S, Theme } from "../lib/types";

export function Settings() {
  const { snap, run, go, be } = useApp();
  const s = snap.settings;
  const save = (patch: Partial<S>) => run((b) => b.saveSettings({ ...s, ...patch }));
  const os = { windows: "Windows", linux: "Linux", macos: "macOS", android: "Android" }[snap.platform] ?? snap.platform;

  return (
    <div className="flex h-full flex-col">
      <ScreenHeader
        title="Ajustes"
        subtitle="Preferencias de NETLoom"
        left={
          <IconButton label="Volver" onClick={() => go({ name: "home" })}>
            <ArrowLeft size={19} />
          </IconButton>
        }
      />
      <div className="flex-1 space-y-5 overflow-y-auto px-5 pb-6">
        <section>
          <SectionLabel>Conexión</SectionLabel>
          <Card className="overflow-hidden">
            <Row
              icon={<Zap size={17} />}
              tone="bg-orange-500/10 text-orange-500"
              title="Conectar al abrir"
              desc="Se conecta al nodo actual cuando arranca la app."
              control={<Toggle label="Conectar al abrir" checked={s.auto_connect} onChange={(v) => save({ auto_connect: v })} />}
            />
            <Divider />
            <Row
              icon={<RefreshCw size={17} />}
              title="Reconectar si se corta"
              desc="Reintenta solo si el servidor deja de responder o cambia la red."
              control={<Toggle label="Reconectar" checked={s.auto_reconnect} onChange={(v) => save({ auto_reconnect: v })} />}
            />
          </Card>
        </section>

        <section>
          <SectionLabel>Sistema</SectionLabel>
          <Card className="overflow-hidden">
            <Row
              icon={<Power size={17} />}
              tone="bg-cyan-500/10 text-cyan-600 dark:text-cyan-300"
              title={`Iniciar con ${os}`}
              desc="Abre NETLoom en la bandeja al iniciar sesión."
              control={<Toggle label="Iniciar con el sistema" checked={s.start_on_boot} onChange={(v) => save({ start_on_boot: v })} />}
            />
          </Card>
        </section>

        <section>
          <SectionLabel>Apariencia</SectionLabel>
          <Segmented<Theme>
            value={s.theme}
            onChange={(theme) => save({ theme })}
            options={[
              { value: "system", label: "Sistema" },
              { value: "dark", label: "Oscuro" },
              { value: "light", label: "Claro" },
            ]}
          />
        </section>

        <section>
          <SectionLabel>Diagnóstico</SectionLabel>
          <Card className="overflow-hidden">
            <Row
              icon={<FileText size={17} />}
              tone="bg-slate-500/10 text-slate-500"
              title="Registros"
              desc="Lo que hace la app, sin contraseñas ni claves."
              onClick={() => go({ name: "logs" })}
              control={<ChevronRight size={18} className="text-slate-400" />}
            />
            <Divider />
            <Row
              icon={<Info size={17} />}
              tone="bg-slate-500/10 text-slate-500"
              title={`NETLoom ${snap.version}`}
              desc={
                <span className="flex items-center gap-1">
                  <MonitorSmartphone size={11} /> {os}
                  {snap.demo && " · modo demostración"}
                </span>
              }
            />
          </Card>
        </section>

        <Button variant="ghost" className="w-full !text-red-500" onClick={() => be.quit()}>
          <LogOut size={15} /> Salir de NETLoom
        </Button>
        <p className="-mt-3 text-center text-[10px] text-slate-400 dark:text-slate-600">Al salir se desconecta la VPN.</p>
      </div>
    </div>
  );
}
