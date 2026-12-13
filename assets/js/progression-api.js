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
        const heading=document.querySelector('.db-heading');
        if(heading&&!document.getElementById('student-profile-line')){
          const profile=document.createElement('p');profile.id='student-profile-line';profile.className='mb-3 text-sm text-blue-100';
          profile.textContent=[data.utilisateur.nom_complet,data.utilisateur.filiere,data.utilisateur.niveau].filter(Boolean).join(' · ');
          heading.parentElement.insertBefore(profile,heading);
        }
      }
      const historyHost=$('live-history');
      if(historyHost){
        let chart=document.getElementById('progression-evolution-chart');
        if(!chart){chart=document.createElement('section');chart.id='progression-evolution-chart';chart.className='mb-5 rounded-2xl border border-white/10 bg-white/5 p-5';historyHost.parentElement.insertBefore(chart,historyHost);}
        chart.replaceChildren();
        const heading=document.createElement('h3');heading.className='mb-3 text-sm font-extrabold text-white';heading.textContent='Évolution des scores enregistrés';chart.appendChild(heading);
        const ordered=[...history].reverse();
        if(ordered.length){
          const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 600 190');svg.setAttribute('role','img');svg.setAttribute('aria-label','Évolution des scores sur 20 au fil des quiz');svg.setAttribute('width','100%');svg.setAttribute('height','auto');
          [0,5,10,15,20].forEach(v=>{const y=154-v*6.2;const line=document.createElementNS(svg.namespaceURI,'line');line.setAttribute('x1','28');line.setAttribute('x2','580');line.setAttribute('y1',String(y));line.setAttribute('y2',String(y));line.setAttribute('stroke','rgba(255,255,255,.14)');svg.appendChild(line);});
          const coords=ordered.map((x,i)=>{const px=28+(ordered.length===1?276:i*552/(ordered.length-1));const py=154-(Math.max(0,Math.min(20,Number(x.score)||0))*6.2);return [px,py]});
          const poly=document.createElementNS(svg.namespaceURI,'polyline');poly.setAttribute('points',coords.map(p=>p.join(',')).join(' '));poly.setAttribute('fill','none');poly.setAttribute('stroke','#60A5FA');poly.setAttribute('stroke-width','4');poly.setAttribute('stroke-linecap','round');poly.setAttribute('stroke-linejoin','round');svg.appendChild(poly);
          coords.forEach((p,i)=>{const circle=document.createElementNS(svg.namespaceURI,'circle');circle.setAttribute('cx',String(p[0]));circle.setAttribute('cy',String(p[1]));circle.setAttribute('r','5');circle.setAttribute('fill','#BFDBFE');const title=document.createElementNS(svg.namespaceURI,'title');title.textContent=number(ordered[i].score)+'/20 · '+new Date(ordered[i].date_passage).toLocaleDateString('fr-FR');circle.appendChild(title);svg.appendChild(circle);});
          chart.appendChild(svg);
          const legend=document.createElement('p');legend.className='mt-2 text-xs text-blue-100';legend.textContent='Affichage des '+ordered.length+' résultats les plus récents disponibles.';chart.appendChild(legend);
        }else{
          const empty=document.createElement('p');empty.className='text-sm text-blue-100';empty.textContent='Le graphique apparaîtra après votre premier quiz enregistré.';chart.appendChild(empty);
        }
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