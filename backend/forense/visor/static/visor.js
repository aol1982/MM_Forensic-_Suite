/* ForenseApple — Copyright © 2026 Alfredo Molina, MM Consulting. Todos los derechos reservados.
   Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt. */
// Marcadores del perito: clic en la estrella para marcar/desmarcar un hallazgo.
// Envía el cambio al visor; si se rechaza (sesión vencida o sin permiso), no se marca nada.
async function enviarMarca(datos){
  const r = await fetch('/marcar', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(datos)});
  if (!r.ok) { alert('No se pudo guardar el cambio. Vuelva a abrir el visor desde MM Forensic Suite.'); return false; }
  return true;
}

async function marcar(btn){
  const id = btn.dataset.id;
  if (btn.classList.contains('on')){
    if (!confirm('¿Quitar este hallazgo de los marcadores?')) return;
    if (!await enviarMarca({id, quitar:true})) return;
    btn.classList.remove('on'); btn.textContent='☆'; btn.closest('[data-fila]')?.classList.remove('marc');
    return;
  }
  const etiqueta = prompt('Etiqueta del hallazgo (agrupa el informe):', localStorage.getItem('ultimaEtiqueta') || 'Hallazgo');
  if (etiqueta === null) return;
  const nota = prompt('Nota del perito (opcional):', '') || '';
  try { localStorage.setItem('ultimaEtiqueta', etiqueta); } catch(e) {}
  if (!await enviarMarca({id, etiqueta, nota})) return;
  btn.classList.add('on'); btn.textContent='★'; btn.closest('[data-fila]')?.classList.add('marc');
}
