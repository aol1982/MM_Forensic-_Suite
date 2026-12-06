/* ForenseApple — Copyright © 2026 Ing. Octavio Alfredo Montes Molina. Todos los derechos reservados.
   Uso privativo y exclusivo del titular. Prohibida su copia, modificación o distribución sin autorización escrita. Ver LICENCIA.txt. */
// Marcadores del perito: clic en la estrella para marcar/desmarcar un hallazgo.
async function marcar(btn){
  const id = btn.dataset.id;
  if (btn.classList.contains('on')){
    if (!confirm('¿Quitar este hallazgo de los marcadores?')) return;
    await fetch('/marcar', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id, quitar:true})});
    btn.classList.remove('on'); btn.textContent='☆'; btn.closest('[data-fila]')?.classList.remove('marc');
    return;
  }
  const etiqueta = prompt('Etiqueta del hallazgo (agrupa el informe):', localStorage.getItem('ultimaEtiqueta') || 'Hallazgo');
  if (etiqueta === null) return;
  const nota = prompt('Nota del perito (opcional):', '') || '';
  try { localStorage.setItem('ultimaEtiqueta', etiqueta); } catch(e) {}
  await fetch('/marcar', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id, etiqueta, nota})});
  btn.classList.add('on'); btn.textContent='★'; btn.closest('[data-fila]')?.classList.add('marc');
}
