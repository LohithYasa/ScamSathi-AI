const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
let token=localStorage.getItem('scamsathi_token')||'', currentUser=null, authMode='login', chart=null;
const api=async(path,opts={})=>{const headers={...(opts.headers||{})};if(token)headers.Authorization='Bearer '+token;if(!(opts.body instanceof FormData)&&opts.body)headers['Content-Type']='application/json';const r=await fetch(path,{...opts,headers});let data={};try{data=await r.json()}catch{}if(!r.ok)throw new Error(data.detail||'Something went wrong');return data};
function toast(msg){const t=$('#toast');t.textContent=msg;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2800)}
function setAuthMode(mode){authMode=mode;$$('[data-auth]').forEach(b=>b.classList.toggle('active',b.dataset.auth===mode));$('#nameField').classList.toggle('hidden',mode!=='register');$('#authSubmit').innerHTML=mode==='login'?'Sign in securely <span>→</span>':'Create secure account <span>→</span>';$('#password').autocomplete=mode==='login'?'current-password':'new-password';$('#authError').textContent=''}
$$('[data-auth]').forEach(b=>b.addEventListener('click',()=>setAuthMode(b.dataset.auth)));
$('#authForm').addEventListener('submit',async e=>{e.preventDefault();const body={email:$('#email').value.trim(),password:$('#password').value};if(authMode==='register')Object.assign(body,{name:$('#name').value.trim()});$('#authSubmit').disabled=true;$('#authSubmit').textContent='Please wait…';try{const d=await api('/api/auth/'+authMode,{method:'POST',body:JSON.stringify(body)});token=d.token;localStorage.setItem('scamsathi_token',token);currentUser=d.user;showApp()}catch(err){$('#authError').textContent=err.message}finally{$('#authSubmit').disabled=false;setAuthMode(authMode)}});
function showApp(){if(!token){$('#authView').classList.remove('hidden');$('#appView').classList.add('hidden');return}$('#authView').classList.add('hidden');$('#appView').classList.remove('hidden');if(currentUser){$('#profileName').textContent=currentUser.name;$('#profileEmail').textContent=currentUser.email;$('#avatar').textContent=currentUser.name[0].toUpperCase();$('#welcomeName').textContent=currentUser.name.split(' ')[0]}loadDashboard();}
async function boot(){if(!token)return;try{const d=await api('/api/auth/me');currentUser=d.user;showApp()}catch{token='';localStorage.removeItem('scamsathi_token')}}
$('#logout').addEventListener('click',()=>{token='';currentUser=null;localStorage.removeItem('scamsathi_token');$('#appView').classList.add('hidden');$('#authView').classList.remove('hidden');toast('You have signed out')});
const pageNames={dashboard:'Overview',message:'Message scanner',url:'URL scanner',qr:'QR scanner',image:'Screenshot scanner',audio:'Audio analysis',assistant:'AI assistant',community:'Community reports',history:'Scan history'};
function go(page){if(!pageNames[page])return;$$('.page').forEach(p=>p.classList.toggle('active',p.id==='page-'+page));$$('.nav-item').forEach(b=>b.classList.toggle('active',b.dataset.page===page));$('#crumb').textContent=pageNames[page];$('#pageTitle').textContent=page==='dashboard'?'Security overview':pageNames[page];if(page==='dashboard')loadDashboard();if(page==='history')loadHistory();if(page==='community')loadCommunity();window.scrollTo({top:0,behavior:'smooth'})}
$$('.nav-item').forEach(b=>b.addEventListener('click',()=>go(b.dataset.page)));$$('[data-goto]').forEach(b=>b.addEventListener('click',()=>go(b.dataset.goto)));
$('#helpBtn').addEventListener('click',()=>{$('#modalContent').innerHTML='<h3>ScamSathi quick guide</h3><p>1. Choose a scanner from the left menu.<br>2. Submit only sample or non-sensitive content.<br>3. Review the risk score and each finding.<br>4. Use the recommendation and verify through official channels.</p><p><b>Remember:</b> a low score is not proof that something is safe. ScamSathi is a prototype and does not replace bank, law-enforcement or professional security services.</p>' ;$('#resultModal').classList.remove('hidden')});$('#closeModal').onclick=()=>$('#resultModal').classList.add('hidden');$('.modal-backdrop').onclick=()=>$('#resultModal').classList.add('hidden');
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function riskClass(v){return String(v||'low').toLowerCase()}
function table(items){if(!items.length)return '<div class="empty-state">No scans yet. Run your first security check to see activity here.</div>';return `<table class="data-table"><thead><tr><th>TYPE</th><th>INPUT</th><th>RISK</th><th>SCORE</th><th>DATE</th><th></th></tr></thead><tbody>${items.map(x=>`<tr><td>${esc(x.scan_type)}</td><td title="${esc(x.input_preview)}">${esc((x.input_preview||'').slice(0,48))}</td><td><span class="risk-badge risk-${riskClass(x.risk_level)}">${esc(x.risk_level)}</span></td><td>${x.risk_score}/100</td><td>${new Date(x.created_at+'Z').toLocaleString()}</td><td>${x.id?`<button class="text-btn" onclick="downloadReport(${x.id})">PDF ↓</button>`:''}</td></tr>`).join('')}</tbody></table>`}
window.downloadReport=async id=>{try{const r=await fetch(`/api/report/${id}.pdf`,{headers:{Authorization:'Bearer '+token}});if(!r.ok){let d=await r.json();throw new Error(d.detail||'Report unavailable')}const blob=await r.blob(),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=`scamsathi-scan-${id}.pdf`;a.click();URL.revokeObjectURL(url)}catch(e){toast(e.message)}};
async function loadDashboard(){try{const d=await api('/api/dashboard');$('#statTotal').textContent=d.total;$('#statHigh').textContent=d.high;$('#statMedium').textContent=d.medium;$('#statReports').textContent=d.reports;$('#chartTotal').textContent=d.total;$('#legendHigh').textContent=d.high;$('#legendMedium').textContent=d.medium;$('#legendLow').textContent=d.low;$('#recentList').innerHTML=table(d.recent);const ctx=$('#riskChart');if(chart)chart.destroy();chart=new Chart(ctx,{type:'doughnut',data:{labels:['High','Medium','Low'],datasets:[{data:[d.high,d.medium,d.low],backgroundColor:['#df5965','#e7a33c','#22a783'],borderWidth:0,hoverOffset:4}]},options:{responsive:true,maintainAspectRatio:false,cutout:'76%',plugins:{legend:{display:false},tooltip:{enabled:true}}}})}catch(e){toast(e.message)}}
async function loadHistory(){try{const d=await api('/api/history');$('#historyList').innerHTML=table(d.items)}catch(e){toast(e.message)}}$('#refreshHistory').onclick=loadHistory;
function renderResult(host,d){const cls=riskClass(d.risk_level);$(host).innerHTML=`<div class="result-card"><div class="result-top"><div><div class="eyebrow">SCAN COMPLETE · #${d.scan_id||'LIVE'}</div><h3>${esc(d.verdict)}</h3><p>Review the signals below before deciding what to do.</p></div><div class="score-wrap"><div class="score-ring ${cls}">${d.risk_score}</div><div><div class="result-verdict">${esc(d.risk_level)} risk</div><small style="color:#9aa6b4;font-size:9px">out of 100</small></div></div></div><div class="result-findings">${d.findings.map(f=>`<div class="finding"><span class="finding-tag">${esc(f.severity)} signal</span><br><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></div>`).join('')}</div><div class="recommendation"><b>Recommended next step</b><br>${esc(d.recommendation)}</div><p style="font-size:9px;color:#9ba7b4;line-height:1.5;margin:12px 0 0">${esc(d.disclaimer||'This is an assistive heuristic assessment, not a guarantee.')}</p><div class="result-actions"><button class="btn secondary small" onclick="copyResult(this)">Copy summary</button>${d.scan_id?`<button class="btn primary small" onclick="downloadReport(${d.scan_id})">Download PDF ↓</button>`:''}</div></div>`;$(host).scrollIntoView({behavior:'smooth',block:'nearest'})}
window.copyResult=btn=>{const card=btn.closest('.result-card');navigator.clipboard?.writeText(card.innerText).then(()=>toast('Summary copied')).catch(()=>toast('Copy unavailable in this browser'))};
async function doScan(type,content,host){if(!content.trim()){toast('Please enter content to analyse');return}try{const d=await api('/api/scan',{method:'POST',body:JSON.stringify({scan_type:type,content})});renderResult(host,d);loadDashboard()}catch(e){toast(e.message)}}
$('#scanMessage').onclick=()=>doScan('message',$('#messageInput').value,'#messageResult');$('#scanUrl').onclick=()=>doScan('url',$('#urlInput').value,'#urlResult');$('#scanAudio').onclick=()=>doScan('audio',$('#audioInput').value,'#audioResult');$('#messageInput').addEventListener('input',()=>$('#messageCount').textContent=$('#messageInput').value.length.toLocaleString()+' / 12,000');
$$('[data-sample]').forEach(b=>b.addEventListener('click',()=>{const samples={message:'ALERT: Your bank account will be blocked today. Complete KYC immediately. Share your OTP with our customer care executive to avoid suspension. Click http://bank-kyc-verify.example to continue.',safe:'Hi! Our study group meeting is at 4 PM tomorrow in the library. Please bring your notes.' ,url:'http://secure-bank-kyc-update.example.top/login?verify=now',safeurl:'https://example.com'};const v=samples[b.dataset.sample];if(b.dataset.sample==='message'||b.dataset.sample==='safe'){$('#messageInput').value=v;$('#messageCount').textContent=v.length+' / 12,000'}else $('#urlInput').value=v}));
function bindFile(inputId,chooseId,nameId,buttonId,endpoint,resultHost){const inp=$(inputId),btn=$(buttonId);$(chooseId).onclick=()=>inp.click();inp.onchange=()=>{const f=inp.files[0];$(nameId).textContent=f?f.name:'';btn.disabled=!f};btn.onclick=async()=>{const f=inp.files[0];if(!f)return;const fd=new FormData();fd.append('file',f);btn.disabled=true;btn.textContent='Analysing…';try{const d=await api(endpoint,{method:'POST',body:fd});renderResult(resultHost,d);if(d.extracted_text)$(resultHost).insertAdjacentHTML('afterbegin',`<div class="panel" style="margin-bottom:12px"><b style="font-size:11px">Extracted text preview</b><p style="white-space:pre-wrap;font-size:10px;color:#718196">${esc(d.extracted_text)}</p></div>`);if(d.decoded_content)$(resultHost).insertAdjacentHTML('afterbegin',`<div class="panel" style="margin-bottom:12px"><b style="font-size:11px">Decoded QR content</b><p style="word-break:break-all;font-size:10px">${esc(d.decoded_content)}</p></div>`);loadDashboard()}catch(e){toast(e.message)}finally{btn.disabled=false;btn.textContent=buttonId==='#scanQr'?'Decode & analyse QR →':'Extract text & analyse →'}}}
bindFile('#qrFile','#qrChoose','#qrFilename','#scanQr','/api/scan/qr','#qrResult');bindFile('#imageFile','#imageChoose','#imageFilename','#scanImage','/api/scan/image','#imageResult');
$('#submitReport').onclick=async()=>{try{const d=await api('/api/community',{method:'POST',body:JSON.stringify({report_type:$('#reportType').value,indicator:$('#reportIndicator').value,description:$('#reportDescription').value})});$('#reportFeedback').textContent='Report #'+d.id+' saved — '+d.status;$('#reportIndicator').value='';$('#reportDescription').value='';loadCommunity();loadDashboard()}catch(e){toast(e.message)}};
async function loadCommunity(){try{const d=await api('/api/community');$('#communityList').innerHTML=d.items.length?d.items.map(x=>`<div class="community-item"><b>${esc(x.indicator)}</b><p>${esc(x.description)}</p><small>${esc(x.report_type)} · ${esc(x.status)} · ${new Date(x.created_at+'Z').toLocaleString()}</small></div>`).join(''):'<div class="empty-state">No reports submitted yet.</div>'}catch(e){toast(e.message)}}

// Gemini-powered ScamSathi AI chatbot
let chatHistory = [];
let chatSending = false;

async function sendChat(text) {
    const input = $('#chatInput');
    const q = (text || input.value).trim();

    if (!q || chatSending) return;

    const box = $('#chatMessages');

    // Display the user's message
    box.insertAdjacentHTML(
        'beforeend',
        `<div class="user-message">${esc(q)}</div>`
    );

    input.value = '';
    chatSending = true;

    const sendButton = $('#sendChat');
    sendButton.disabled = true;

    const loadingId = 'chat-loading-' + Date.now();

    box.insertAdjacentHTML(
        'beforeend',
        `<div class="bot-message" id="${loadingId}">ScamSathi AI is thinking...</div>`
    );

    box.scrollTop = box.scrollHeight;

    try {
        const data = await api('/api/chat', {
            method: 'POST',
            body: JSON.stringify({
                message: q,
                history: chatHistory
            })
        });

        const answer = data.reply || 'I could not generate a response. Please try again.';

        // Replace loading message with Gemini's response
        const loadingElement = document.getElementById(loadingId);

        if (loadingElement) {
            loadingElement.textContent = answer;
        }

        // Save conversation context for follow-up questions
        chatHistory.push(
            { role: 'user', content: q },
            { role: 'model', content: answer }
        );

        // Keep only the most recent 10 messages
        chatHistory = chatHistory.slice(-10);

    } catch (error) {
        const loadingElement = document.getElementById(loadingId);

        if (loadingElement) {
            loadingElement.textContent =
                'Unable to contact the AI service: ' + error.message;
        }
    } finally {
        chatSending = false;
        sendButton.disabled = false;
        box.scrollTop = box.scrollHeight;
    }
}

$('#sendChat').onclick = () => sendChat();

$('#chatInput').addEventListener('keydown', e => {
    if (e.key === 'Enter') sendChat();
});

$$('[data-prompt]').forEach(button => {
    button.onclick = () => sendChat(button.dataset.prompt);
});

const translations={te:{message:'సందేశ స్కానర్',url:'లింక్ స్కానర్',qr:'QR స్కానర్',assistant:'AI సహాయకుడు'},hi:{message:'संदेश स्कैनर',url:'लिंक स्कैनर',qr:'QR स्कैनर',assistant:'AI सहायक'}};$('#language').onchange=e=>{const lang=e.target.value;$$('.nav-item').forEach(b=>{const p=b.dataset.page;if(translations[lang]?.[p])b.lastChild.textContent=' '+translations[lang][p];else b.lastChild.textContent=' '+pageNames[p]});toast(lang==='en'?'Interface language: English':lang==='te'?'కొన్ని మెను లేబుళ్లు తెలుగులో చూపబడతాయి':'कुछ मेनू नाम हिंदी में दिखाए जाएंगे')};
boot();
