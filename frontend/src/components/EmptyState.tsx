export function EmptyState({ ready, adbError }: { ready: boolean; adbError?: string | null }) {
  return (
    <div className="panel relative grid min-h-[320px] place-items-center overflow-hidden p-10 text-center">
      <div className="pointer-events-none absolute inset-0 opacity-[0.07] [background-image:linear-gradient(var(--color-probe)_1px,transparent_1px),linear-gradient(90deg,var(--color-probe)_1px,transparent_1px)] [background-size:32px_32px]" />
      <div className="relative">
        <div className="relative mx-auto mb-5 grid h-24 w-24 place-items-center">
          <span className="absolute inset-0 animate-ping rounded-full border border-probe/30" />
          <span className="absolute inset-3 rounded-full border border-probe/40" />
          <svg viewBox="0 0 24 24" className="h-9 w-9 text-probe" fill="none" stroke="currentColor" strokeWidth="1.5">
            <path d="M12 2v6M9 5h6M8 8h8v4a4 4 0 0 1-8 0V8ZM12 16v6" />
          </svg>
        </div>
        <h2 className="text-lg font-semibold text-white">
          {ready ? "Conecta el dispositivo por USB" : "Preparando el motor forense…"}
        </h2>
        {ready ? (
          <div className="mx-auto mt-3 max-w-lg space-y-2 text-left text-sm text-slate-400">
            <p>
              La suite detecta la marca y el modelo automáticamente y muestra las acciones disponibles para cada tipo de
              equipo. Usa un cable de datos (no solo de carga), conectado directamente a la computadora.
            </p>
            <p>
              <b className="text-slate-200">iPhone / iPad:</b> desbloquéalo y pulsa «Confiar» cuando lo pida.
            </p>
            <p>
              <b className="text-slate-200">Android (Samsung, Xiaomi, Motorola, Huawei, Google…):</b> activa Ajustes ›
              Opciones de desarrollador › Depuración USB y acepta la huella de esta computadora.
            </p>
            {adbError && <p className="text-caution">{adbError}</p>}
          </div>
        ) : (
          <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">Verificando drivers USB y servicios del sistema.</p>
        )}
      </div>
    </div>
  );
}
