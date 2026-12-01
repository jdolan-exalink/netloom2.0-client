import { ArrowLeft, Copy } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { IconButton, ScreenHeader, cx } from "../components/ui";
import { useApp } from "../lib/app";

function tone(line: string) {
  if (/\b(ERROR)\b/.test(line)) return "text-red-500 dark:text-red-400";
  if (/\bWARN\b/.test(line)) return "text-amber-600 dark:text-amber-400";
  if (/conectado|túnel abajo|guardado/i.test(line)) return "text-emerald-600 dark:text-emerald-400";
  return "text-slate-600 dark:text-slate-400";
}

export function Logs() {
  const { be, go, toast } = useApp();
  const [lines, setLines] = useState<string[]>([]);
  const end = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let alive = true;
    const load = () => be.readLogs(400).then((l) => alive && setLines(l));
    load();
    const t = window.setInterval(load, 2000);
    return () => {
      alive = false;
      window.clearInterval(t);
    };
  }, [be]);

  useEffect(() => {
    end.current?.scrollIntoView({ block: "end" });
  }, [lines.length]);

  return (
    <div className="flex h-full flex-col">
      <ScreenHeader
        title="Registros"
        subtitle="Se actualiza solo"
        left={
          <IconButton label="Volver" onClick={() => go({ name: "settings" })}>
            <ArrowLeft size={19} />
          </IconButton>
        }
        right={
          <IconButton
            label="Copiar todo"
            onClick={() => {
              void navigator.clipboard?.writeText(lines.join("\n"));
              toast("Registros copiados", "ok");
            }}
          >
            <Copy size={17} />
          </IconButton>
        }
      />
      <div className="mx-5 mb-4 flex-1 overflow-y-auto rounded-3xl border border-slate-200 bg-white p-3 font-mono text-[10.5px] leading-[1.55] dark:border-white/[.06] dark:bg-slate-950/70">
        {lines.length === 0 && <p className="p-2 text-slate-400">Sin registros todavía.</p>}
        {lines.map((l, i) => (
          <div key={i} className={cx("whitespace-pre-wrap break-all", tone(l))}>
            {l}
          </div>
        ))}
        <div ref={end} />
      </div>
    </div>
  );
}
