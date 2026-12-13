(() => {
  'use strict';
  const grid=document.getElementById('d1-subject-grid');
  if(!grid)return;
  const wrap=grid.parentElement;
  const note=document.createElement('p');note.className='mb-4 text-sm text-slate-500';note.setAttribute('role','status');note.textContent='Chargement du catalogue depuis Cloudflare D1…';
  const filters=document.createElement('div');filters.className='mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4';
  const search=document.createElement('input');search.type='search';search.placeholder='Rechercher une matière';search.setAttribute('aria-label','Rechercher une matière');search.className='rounded-xl border border-slate-200 bg-white p-3 text-sm';
  const field=(label,id)=>{const s=document.createElement('select');s.id=id;s.className='rounded-xl border border-slate-200 bg-white p-3 text-sm';s.setAttribute('aria-label',label);const o=document.createElement('option');o.value='';o.textContent=label+' : toutes';s.appendChild(o);return s};
  const filiere=field('Filière','catalogue-filiere'),niveau=field('Niveau','catalogue-niveau'),sort=field('Tri','catalogue-sort');
  [['Nom A → Z','name'],['Plus de cours','courses'],['Plus de quiz','quizzes']].forEach(([label,value])=>{const o=document.createElement('option');o.value=value;o.textContent=label;sort.appendChild(o)});
  filters.append(search,filiere,niveau,sort);wrap.insertBefore(filters,grid);wrap.insertBefore(note,filters);
  grid.id='d1-subject-grid';grid.replaceChildren();
  let all=[];
  const escape=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  function render(){
    const term=search.value.trim().toLocaleLowerCase('fr');
    let items=all.filter(x=>(!filiere.value||x.filiere===filiere.value)&&(!niveau.value||x.niveau===niveau.value)&&(!term||(x.nom+' '+(x.description||'')).toLocaleLowerCase('fr').includes(term)));
    if(sort.value==='courses')items.sort((a,b)=>Number(b.cours_count)-Number(a.cours_count));
    else if(sort.value==='quizzes')items.sort((a,b)=>Number(b.quiz_count)-Number(a.quiz_count));
    else items.sort((a,b)=>a.nom.localeCompare(b.nom,'fr'));
    grid.innerHTML=items.length?items.map(x=>'<article class="subject-card"><div class="subject-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5h16M4 12h16M4 19h16"/><circle cx="7" cy="5" r="1"/><circle cx="7" cy="12" r="1"/><circle cx="7" cy="19" r="1"/></svg></div><p class="mt-5 text-xs font-extrabold uppercase tracking-widest text-brand">'+escape(x.filiere||'Filière non renseignée')+'</p><h3 class="mt-2 text-xl font-extrabold text-navy">'+escape(x.nom)+'</h3><p class="mt-3 text-sm leading-7 text-slate-600">'+escape(x.description||'Description non renseignée.')+'</p><div class="mt-5 flex flex-wrap gap-2 text-xs font-semibold text-slate-500"><span>'+escape(x.niveau||'Niveau non renseigné')+'</span><span>· '+Number(x.cours_count||0)+' cours</span><span>· '+Number(x.quiz_count||0)+' quiz</span></div><div class="mt-6 border-t border-slate-100 pt-4"><a href="quiz.html?matiere_id='+encodeURIComponent(x.id)+'" class="text-sm font-extrabold text-brand">Voir les quiz publiés →</a></div></article>').join(''):'<p class="col-span-full rounded-2xl border border-dashed border-slate-300 p-8 text-center text-sm text-slate-500">Aucune matière ne correspond aux filtres. Les contenus affichés dépendent des enregistrements publiés dans D1.</p>';
    note.textContent=items.length+' matière(s) trouvée(s) dans le catalogue D1.';
  }
  [search,filiere,niveau,sort].forEach(x=>x.addEventListener('input',render));
  fetch('/api/matieres',{credentials:'same-origin',cache:'no-store',headers:{'X-Requested-With':'XMLHttpRequest'}})
    .then(async r=>{const d=await r.json();if(!r.ok)throw new Error(d.error||'Catalogue indisponible');return d})
    .then(data=>{
      all=data.matieres||[];
      [...new Set(all.map(x=>x.filiere).filter(Boolean))].sort().forEach(v=>{const o=document.createElement('option');o.value=v;o.textContent=v;filiere.appendChild(o)});
      [...new Set(all.map(x=>x.niveau).filter(Boolean))].sort().forEach(v=>{const o=document.createElement('option');o.value=v;o.textContent=v;niveau.appendChild(o)});
      render();
    }).catch(error=>{note.textContent='Impossible de charger le catalogue : '+error.message;grid.innerHTML='<p class="col-span-full rounded-xl bg-red-50 p-5 text-sm text-red-700">Le catalogue D1 est temporairement indisponible. Réessayez plus tard.</p>'});
})();