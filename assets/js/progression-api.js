(() => {
  'use strict';
  const $=id=>document.getElementById(id);
  const number=n=>Number(n||0).toLocaleString('fr-FR',{maximumFractionDigits:1});
  const safe=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  async function load(){
    ['live-kpis','live-subjects','live-history','live-badges'].forEach(id=>{if($(id))$(id).setAttribute('aria-busy','true')});
    try{
      const response=await fetch('/api/progression',{credentials:'same-origin',cache:'no-store',headers:{'X-Requested-With':'XMLHttpRequest'}});
      const data=await response.json().catch(()=>({}));
      if(response.status===401){
        const login='<div class="rounded-2xl border border-white/15 bg-white/5 p-6 text-sm leading-7 text-blue-100">Connectez-vous pour consulter vos résultats enregistrés dans Cloudflare D1. <a href="auth.html#connexion" class="font-extrabold text-white underline underline-offset-4">Se connecter</a></div>';
        ['live-kpis','live-subjects','live-history','live-badges'].forEach(id=>{if($(id))$(id).innerHTML=login});
        return;
      }
      if(!response.ok)throw new Error(data.error||'Chargement impossible.');
      const s=data.resume||{}, subjects=data.matieres||[], history=data.activites||[];
      const count=Number(s.quiz_completes)||0, avg=Number(s.moyenne)||0, passed=Number(s.reussites)||0, best=Number(s.meilleur_score)||0;
      if($('live-kpis'))$('live-kpis').innerHTML=[
        ['Moyenne générale',count?number(avg)+'/20':'—','Calculée depuis vos résultats D1'],
        ['Quiz complétés',String(count),'Tentatives enregistrées'],
        ['Quiz réussis',String(passed),'Score supérieur ou égal à 12/20'],
        ['Meilleur score',count?number(best)+'/20':'—','Meilleur résultat enregistré']
      ].map(([label,value,note])=>'<article class="db-kpi"><div class="db-kpi-label">'+safe(label)+'</div><div class="db-kpi-value">'+safe(value)+'</div><span class="db-kpi-note">'+safe(note)+'</span></article>').join('');
      if($('live-subjects'))$('live-subjects').innerHTML=subjects.length?subjects.map(m=>{
        const n=Number(m.quiz_completes)||0, mean=Number(m.moyenne)||0, width=Math.max(0,Math.min(100,mean*5));
        return '<article class="db-subject"><div class="db-subject-top"><div class="min-w-0 flex-1"><h4>'+safe(m.nom)+'</h4><p>'+n+' quiz · moyenne '+(n?number(mean)+'/20':'non disponible')+'</p></div><strong class="db-percent">'+(n?number(mean)+'/20':'—')+'</strong></div><div class="db-progress-track" role="progressbar" aria-label="Moyenne '+safe(m.nom)+'" aria-valuemin="0" aria-valuemax="20" aria-valuenow="'+(n?mean:0)+'"><span style="width:'+width+'%"></span></div></article>';
      }).join(''):'<p class="rounded-xl border border-dashed border-white/15 p-5 text-sm text-blue-100">Aucune matière active n’est encore renseignée dans la base.</p>';
      if($('live-history'))$('live-history').innerHTML=history.length?history.map(x=>'<div class="db-quiz-row"><span class="db-quiz-dot"></span><div class="min-w-0 flex-1"><h4>'+safe(x.quiz)+'</h4><p>'+safe(x.matiere)+' · '+safe(new Date(x.date_passage).toLocaleString('fr-FR'))+'</p></div><strong class="db-grade">'+number(x.score)+'/20</strong></div>').join(''):'<p class="rounded-xl border border-dashed border-white/15 p-5 text-sm text-blue-100">Aucun quiz terminé. Les résultats apparaîtront ici après votre première soumission.</p>';
      if($('live-badges'))$('live-badges').innerHTML='<div class="rounded-xl border border-white/10 bg-white/5 p-5 text-sm leading-6 text-blue-100">Les indicateurs ci-dessus sont calculés à partir des résultats réellement enregistrés. Les récompenses seront affichées lorsqu’un système de badges sera défini.</div>';
      if(data.utilisateur){
        document.querySelectorAll('[data-student-name]').forEach(el=>el.textContent=data.utilisateur.nom_complet||'Élève');
      }
    }catch(error){
      if($('live-kpis'))$('live-kpis').innerHTML='<p role="alert" class="rounded-xl border border-red-300/20 bg-red-400/10 p-5 text-sm text-red-100">'+safe(error.message)+' <button id="retry-progression" type="button" class="ml-2 underline">Réessayer</button></p>';
      $('retry-progression')?.addEventListener('click',load);
    }finally{
      ['live-kpis','live-subjects','live-history','live-badges'].forEach(id=>{if($(id))$(id).removeAttribute('aria-busy')});
    }
  }
  document.addEventListener('click',event=>{if(event.target.closest('#reset-stats')){event.preventDefault();event.stopImmediatePropagation();load();}},true);
  window.addEventListener('focus',load);
  load();
})();