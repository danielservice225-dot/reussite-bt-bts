(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const API = '/api';
  const state = { subjects: [], quizzes: [], quiz: null, questions: [], index: 0, answers: new Map(), startedAt: 0, attempt: '', selectedSubject: null, busy: false };
  const csrf = () => {
    const item = document.cookie.split(';').map(x => x.trim()).find(x => x.startsWith('reussite_csrf='));
    return item ? decodeURIComponent(item.slice('reussite_csrf='.length)) : '';
  };
  async function api(path, options = {}) {
    const response = await fetch(API + path, {
      credentials: 'same-origin', cache: 'no-store', ...options,
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest',
        ...(options.method && options.method !== 'GET' ? { 'X-CSRF-Token': csrf() } : {}), ...(options.headers || {}) }
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || 'Service indisponible (' + response.status + ').');
    return data;
  }
  function notice(message, kind = 'info') {
    let node = $('quiz-api-notice');
    if (!node) { node = document.createElement('p'); node.id = 'quiz-api-notice'; node.setAttribute('role','status'); node.className = 'mt-4 rounded-xl p-4 text-sm'; $('quiz-intro').appendChild(node); }
    node.textContent = message;
    node.style.background = kind === 'error' ? 'rgba(254,226,226,.9)' : 'rgba(219,234,254,.85)';
    node.style.color = kind === 'error' ? '#991b1b' : '#1e3a8a';
  }
  function uuid() { return crypto.randomUUID(); }
  function showIntro() { $('quiz-intro').hidden = false; $('question-view').hidden = true; $('result-screen').classList.remove('visible'); }
  function showSubjectButtons() {
    const host = $('subject-tabs'); host.replaceChildren();
    state.subjects.forEach(subject => {
      const button = document.createElement('button'); button.type = 'button'; button.className = 'subject-tab';
      button.textContent = subject.nom; button.setAttribute('aria-pressed', String(state.selectedSubject === subject.id));
      button.addEventListener('click', () => selectSubject(subject.id)); host.appendChild(button);
    });
    const count = document.querySelector('.quiz-top .rounded-full');
    if (count) count.textContent = state.quizzes.length + ' quiz publié(s)';
  }
  async function selectSubject(id) {
    state.selectedSubject = Number(id);
    state.subjects.forEach(subject => {
      const button = [...$('subject-tabs').children].find(x => x.textContent === subject.nom);
      if (button) button.setAttribute('aria-pressed', String(subject.id === state.selectedSubject));
    });
    try {
      const data = await api('/quizzes?matiere_id=' + encodeURIComponent(id));
      state.quizzes = data.quizzes || [];
      const previous = $('quiz-select'); if (previous) previous.remove();
      const select = document.createElement('select'); select.id = 'quiz-select'; select.className = 'mt-4 w-full rounded-xl border border-slate-200 bg-white p-3 text-sm';
      select.setAttribute('aria-label','Choisir un quiz');
      if (!state.quizzes.length) {
        const option = document.createElement('option'); option.textContent = 'Aucun quiz publié pour cette matière'; option.value = ''; select.appendChild(option);
      } else {
        state.quizzes.forEach((quiz,index) => { const option=document.createElement('option'); option.value=quiz.id; option.textContent=quiz.titre + ' · ' + quiz.questions_count + ' question(s)'; select.appendChild(option); });
      }
      $('start-quiz').before(select);
      $('start-quiz').disabled = !state.quizzes.length;
      $('intro-description').textContent = state.quizzes.length
        ? 'Sélectionnez une série publiée par un enseignant. Les réponses et le score seront vérifiés et enregistrés sur le serveur.'
        : 'Aucun exercice n’est actuellement publié dans cette matière. Revenez plus tard ou consultez une autre matière.';
      $('quiz-intro').hidden = false; $('question-view').hidden = true; $('result-screen').classList.remove('visible');
    } catch (error) { notice(error.message, 'error'); }
  }
  async function load() {
    try {
      const data = await api('/matieres');
      state.subjects = data.matieres || [];
      if (!state.subjects.length) {
        $('subject-tabs').replaceChildren();
        $('intro-description').textContent = 'Aucune matière n’est encore publiée dans la base de données. Les séries apparaîtront ici après leur création par un enseignant.';
        $('start-quiz').disabled = true; notice('Le catalogue D1 ne contient actuellement aucune matière active. Aucune question de démonstration ne sera affichée.'); return;
      }
      showSubjectButtons();
      const requested = Number(new URLSearchParams(location.search).get('matiere_id'));
      const initial = state.subjects.find(x => x.id === requested) || state.subjects[0];
      await selectSubject(initial.id);
      await restoreDraft();
    } catch (error) { notice(error.message, 'error'); $('start-quiz').disabled = true; }
  }
  function currentValue() {
    const q = state.questions[state.index];
    if (q.type === 'qcm_multiple') return [...$('answer-list').querySelectorAll('input:checked')].map(x => Number(x.value));
    if (q.type === 'texte_libre' || q.type === 'numerique') return $('answer-value')?.value ?? '';
    return $('answer-list').querySelector('[data-selected="true"]')?.dataset.answerId ?? null;
  }
  function renderQuestion() {
    const q = state.questions[state.index];
    $('question-counter').textContent = 'Question ' + (state.index + 1) + ' sur ' + state.questions.length;
    $('question-subject').textContent = state.quiz.matiere;
    $('question-text').textContent = q.enonce;
    $('progress-track').setAttribute('aria-valuemax', String(state.questions.length));
    $('progress-track').setAttribute('aria-valuenow', String(state.index));
    $('progress-fill').style.width = (state.index / state.questions.length * 100) + '%';
    $('answer-list').replaceChildren();
    $('feedback').classList.remove('visible','wrong');
    $('next-question').classList.remove('visible');
    if (q.type === 'texte_libre' || q.type === 'numerique') {
      const input=document.createElement('input'); input.id='answer-value'; input.type=q.type==='numerique'?'number':'text';
      input.className='w-full rounded-xl border border-slate-200 p-4'; input.placeholder=q.type==='numerique'?'Saisissez une valeur numérique':'Saisissez votre réponse';
      input.setAttribute('aria-label','Votre réponse'); input.value=state.answers.get(q.id) ?? ''; $('answer-list').appendChild(input);
    } else {
      (q.reponses || []).forEach((answer,index) => {
        const label=document.createElement('label'); label.className='answer-option'; label.style.display='flex'; label.style.alignItems='center'; label.style.gap='12px';
        const input=document.createElement('input'); input.type=q.type==='qcm_multiple'?'checkbox':'radio'; input.name='answer'; input.value=answer.id;
        const text=document.createElement('span'); text.textContent=answer.texte;
        label.append(input,text); $('answer-list').appendChild(label);
        const saved=state.answers.get(q.id);
        if(q.type==='qcm_multiple' && Array.isArray(saved) && saved.includes(answer.id)){input.checked=true;}
        if(q.type!=='qcm_multiple' && Number(saved)===Number(answer.id)){label.dataset.selected='true';label.dataset.answerId=String(answer.id);input.checked=true;}
        if(q.type!=='qcm_multiple') label.addEventListener('click',event=>{
          event.preventDefault(); [...$('answer-list').querySelectorAll('label')].forEach(x=>x.dataset.selected='false');
          label.dataset.selected='true'; label.dataset.answerId=String(answer.id);
          [...$('answer-list').querySelectorAll('input')].forEach(x=>x.checked=false); input.checked=true;
        });
      });
    }
    $('next-question').textContent = state.index === state.questions.length - 1 ? 'Terminer et enregistrer' : 'Question suivante';
    $('next-question').classList.add('visible');
  }
  async function start() {
    const auth=await api('/auth/me');
    if(!auth.user){notice('Connectez-vous pour démarrer un quiz et enregistrer votre résultat dans votre compte.','error');let link=$('quiz-login-link');if(!link){link=document.createElement('a');link.id='quiz-login-link';link.href='auth.html#connexion';link.textContent='Se connecter';link.className='mt-3 inline-flex rounded-xl bg-brand px-4 py-3 font-bold text-white';$('quiz-intro').appendChild(link);}return;}
    const select=$('quiz-select'), id=Number(select?.value);
    if(!id) return;
    try {
      const data=await api('/quizzes/'+id);
      state.quiz=data.quiz; state.questions=data.questions||[]; state.index=0; state.answers=new Map(); state.startedAt=Date.now(); state.attempt=uuid();
      if(!state.questions.length) throw new Error('Ce quiz ne contient pas encore de questions.');
      sessionStorage.setItem('reussite-quiz-draft',JSON.stringify({quizId:id,index:0,answers:[],startedAt:state.startedAt,attempt:state.attempt}));
      $('quiz-intro').hidden=true; $('result-screen').classList.remove('visible'); $('question-view').hidden=false; renderQuestion();
    } catch(error) { notice(error.message,'error'); }
  }
  async function next() {
    if(state.busy) return;
    const q=state.questions[state.index], value=currentValue();
    if(value===null || value==='' || (Array.isArray(value)&&!value.length)) {
      $('feedback-title').textContent='Réponse requise'; $('feedback-explanation').textContent='Choisissez ou saisissez une réponse avant de continuer.'; $('feedback').classList.add('visible','wrong'); return;
    }
    state.answers.set(q.id,value);
    sessionStorage.setItem('reussite-quiz-draft',JSON.stringify({quizId:state.quiz.id,index:state.index,answers:[...state.answers.entries()],startedAt:state.startedAt,attempt:state.attempt}));
    if(state.index < state.questions.length-1) { state.index++; renderQuestion(); return; }
    state.busy=true; $('next-question').disabled=true; $('next-question').textContent='Enregistrement…';
    try {
      const result=await api('/quizzes/'+state.quiz.id+'/submit',{method:'POST',body:JSON.stringify({
        tentative_uid:state.attempt,duree_secondes:Math.round((Date.now()-state.startedAt)/1000),
        reponses:[...state.answers.entries()].map(([question_id,valeur])=>({question_id,valeur}))
      })});
      const score=Number(result.resultat.score)||0;
      $('question-view').hidden=true; $('result-screen').classList.add('visible');
      $('result-score').textContent=score.toLocaleString('fr-FR')+'/20';
      $('result-title').textContent=result.reussi?'Quiz réussi':'Quiz terminé';
      $('result-message').textContent='Résultat calculé par le serveur et enregistré dans votre compte.';
      $('result-correct').textContent=(result.resultat.bonnes_reponses||0)+' bonne(s) réponse(s) sur '+(result.resultat.total_questions||state.questions.length);
      $('result-subject').textContent=state.quiz.matiere;
      let panel=$('quiz-correction'); if(!panel){panel=document.createElement('div');panel.id='quiz-correction';panel.className='mt-6 space-y-3 text-left';$('result-screen').appendChild(panel);}
      panel.replaceChildren();
      (result.correction||[]).forEach((item,index)=>{
        const card=document.createElement('article');card.className='rounded-xl border border-slate-200 bg-white p-4';
        const title=document.createElement('h4');title.className='font-bold';title.textContent=(index+1)+'. '+item.enonce;
        const status=document.createElement('p');status.className='mt-2 text-sm font-semibold';status.textContent=item.correct?'Bonne réponse':'Réponse à revoir';
        const explanation=document.createElement('p');explanation.className='mt-1 text-sm text-slate-600';explanation.textContent=item.explication||('Réponse attendue : '+String(item.reponse_attendue??'Non renseignée'));
        card.append(title,status,explanation);panel.appendChild(card);
      });
      sessionStorage.removeItem('reussite-quiz-draft');
    } catch(error) {
      $('feedback-title').textContent='Enregistrement impossible'; $('feedback-explanation').textContent=error.message; $('feedback').classList.add('visible','wrong');
      $('next-question').disabled=false; $('next-question').textContent='Réessayer la soumission';
    } finally { state.busy=false; }
  }
  async function restoreDraft() {
    try {
      const draft=JSON.parse(sessionStorage.getItem('reussite-quiz-draft')||'null');
      if(!draft||!Number.isInteger(Number(draft.quizId)))return;
      const auth=await api('/auth/me');if(!auth.user)return;
      const data=await api('/quizzes/'+Number(draft.quizId));
      if(!data.questions?.length)return;
      state.quiz=data.quiz;state.questions=data.questions;state.index=Math.min(Math.max(0,Number(draft.index)||0),state.questions.length-1);
      state.answers=new Map(Array.isArray(draft.answers)?draft.answers.map(([key,value])=>[Number(key),value]):[]);state.startedAt=Number(draft.startedAt)||Date.now();state.attempt=draft.attempt||uuid();
      $('quiz-intro').hidden=true;$('question-view').hidden=false;$('result-screen').classList.remove('visible');renderQuestion();
      notice('Votre tentative en cours a été restaurée depuis cette session.');
    } catch { sessionStorage.removeItem('reussite-quiz-draft'); }
  }
  $('start-quiz').addEventListener('click',start);
  $('next-question').addEventListener('click',next);
  $('change-subject').addEventListener('click',()=>{state.quiz=null;showIntro();});
  $('restart-quiz').addEventListener('click',()=>{showIntro(); if(state.selectedSubject) selectSubject(state.selectedSubject);});
  document.querySelectorAll('.faq-question').forEach(button=>button.addEventListener('click',()=>{
    const item=button.closest('.faq-item'),open=item.classList.toggle('open');button.setAttribute('aria-expanded',String(open));
  }));
  const menu=$('menu-toggle'),nav=$('mobile-nav');
  if(menu&&nav){menu.addEventListener('click',()=>{const open=menu.getAttribute('aria-expanded')!=='true';menu.setAttribute('aria-expanded',String(open));nav.classList.toggle('open',open);});
    nav.querySelectorAll('a').forEach(a=>a.addEventListener('click',()=>{nav.classList.remove('open');menu.setAttribute('aria-expanded','false');}));
    document.addEventListener('keydown',e=>{if(e.key==='Escape'){nav.classList.remove('open');menu.setAttribute('aria-expanded','false');}});
  }
  if($('current-year')) $('current-year').textContent=new Date().getFullYear();
  load();
})();