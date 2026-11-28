// User interface: views, dashboard rendering and routing.
const $=s=>document.querySelector(s);
const h=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e};
function box(title,rows,cols){const b=h("section","box");b.append(h("h3","bt",title));const w=cols?h("div","cols"):b;
for(const r of rows){const d=h("div","row");d.append(h("span","k",r[0]),h("span","v "+(r[2]||""),r[1]));w.append(d)}if(cols)b.append(w);return b}
function listBox(title,items,numbered,cls){const b=h("section","box");b.append(h("h3","bt",title));const u=h("ul","list");
items.forEach((t,i)=>{const li=h("li",cls||"");if(numbered)li.append(h("span","p","P"+(i+1)));li.append(document.createTextNode(t));u.append(li)});b.append(u);return b}
const reduce=matchMedia("(prefers-reduced-motion: reduce)").matches;
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function loadStep(parent,label){const s=h("div","step"),t=h("span","t",label),b=h("span","b"),i=h("i"),ok=h("span","c-g","");b.append(i);s.append(t,b,ok);parent.append(s);
if(reduce){i.style.width="100%"}else{for(let p=0;p<=100;p+=5){i.style.width=p+"%";await sleep(18)}}ok.textContent="[OK]"}
function dashboard(raw){const A=analyze(raw),bits=entropyBits(raw),sc=score(A,bits),th=threat(sc),E=crackTimes(bits,A.dict,A.common),root=h("div");
const sCls=scoreCls(sc),hero=h("section","box");hero.append(h("h3","bt","PASSWORD SECURITY DASHBOARD"));
const hh=h("div","hero");hh.append(h("span","n "+sCls,String(sc)),h("span","d","/ 100"),h("span",threatCls(th),"["+th+"]"),h("span",sCls,strength(sc)),h("span",sCls,"Grade "+grade(sc)));hero.append(hh);
const bar=h("div","bar "+sCls);bar.append(document.createElement("i"));bar.firstChild.style.width=sc+"%";hero.append(bar);
hero.append(h("div","row")); hero.lastChild.append(h("span","k","LENGTH"),h("span","v",A.length+" Characters"));root.append(hero);
const dl=A.diversity>=75?["[HIGH]","c-g"]:A.diversity>=50?["[MEDIUM]","c-y"]:["[LOW]","c-r"];
root.append(box("CHARACTER COMPOSITION",[["UPPERCASE",String(A.upper)],["LOWERCASE",String(A.lower)],["NUMBERS",String(A.digit)],["SYMBOLS",String(A.special)],["UNIQUE",A.unique+" / "+A.length],["UNIQUENESS",Math.trunc(A.diversity)+"% "+dl[0],dl[1]]],true));
let ps,pr,pc;if(A.common){ps="[SEVERELY REDUCED]";pr="Common password match";pc="c-r"}else if(A.dict){ps="[REDUCED]";pr="Dictionary word detected";pc="c-r"}
else if(A.leet||A.keyboard||A.seqL||A.seqN){ps="[REDUCED]";pr="Predictable pattern detected";pc="c-y"}else{ps="[NO MAJOR REDUCTION]";pr="No predictable patterns detected";pc="c-g"}
const pt=patterns(A),rows=[["THEORETICAL",Math.trunc(bits)+" bits ["+complexity(bits)+"]","c-c"],["PRACTICAL",ps,pc],["REASON",pr,pc],["SEARCH SPACE",searchSpace(bits),"c-c"],
["DICTIONARY",A.dict?"[DETECTED]":"[CLEAR]",A.dict?"c-r":"c-g"],["COMMON MATCH",A.common?"[DETECTED]":"[NOT FOUND]",A.common?"c-r":"c-g"],["PATTERNS",pt,pt==="[NONE]"?"c-g":"c-r"]];
if(!A.common)rows.push(["BREACH CHECK","Use Live Breach Checker","c-y"]);root.append(box("ENTROPY & PATTERN SCAN",rows));
let eff,risk;if(A.common){eff=E.dictionary;risk="Common password match"}else if(A.dict){eff=E.dictionary;risk="Dictionary word detected"}else if(A.leet){eff=E.hybrid;risk="Predictable substitution detected"}else{eff=E.brute;risk="No faster attack detected"}
root.append(box("ESTIMATED CRACK TIME",[["EFFECTIVE",eff,timeCls(eff)],["PRIMARY RISK",risk,"c-y"],["DICTIONARY",E.dictionary,timeCls(E.dictionary)],["HYBRID",E.hybrid,timeCls(E.hybrid)],["OFFLINE GPU",E.gpu,timeCls(E.gpu)],["BRUTE FORCE",E.brute,timeCls(E.brute)],["ONLINE LIMIT",E.online,timeCls(E.online)]]));
root.append(listBox("INTELLIGENCE SUMMARY",explanations(A,bits).slice(0,3)));
root.append(listBox("RECOMMENDATIONS",recommendations(A).slice(0,6),true));
const ck=(l,ok)=>[l,ok?"[PASS]":"[FAIL]",ok?"c-g":"c-r"];
root.append(box("SECURITY CHECKLIST",[ck("LENGTH >= 12",A.length>=12),ck("MIXED CASE",A.upper>0&&A.lower>0),ck("NUMBERS + SYMBOLS",A.digit>0&&A.special>0),ck("NO DICTIONARY MATCH",!A.dict),ck("NO COMMON MATCH",!A.common),ck("NO KEYBOARD PATTERN",!A.keyboard),ck("NO SEQUENCES",!A.seqL&&!A.seqN),ck("NO PERSONAL DATA",!(A.name||A.year||A.dob||A.phone||A.email))]));
root.append(h("p","note c-g","Scan Completed - Password Guardian"));
const fact=h("p","note","Did you know? "+FACTS[rnd(FACTS.length)]);root.append(fact);return root}
function pwField(placeholder,btnText,onGo,live){const f=h("div","field"),i=h("input");i.type="password";i.placeholder=placeholder;i.autocomplete="off";i.spellcheck=false;i.setAttribute("aria-label",placeholder);
const t=h("button","ghost","Show");t.type="button";t.onclick=()=>{const s=i.type==="password";i.type=s?"text":"password";t.textContent=s?"Hide":"Show"};
const g=h("button",null,btnText);g.type="button";g.onclick=()=>onGo(i.value);i.addEventListener("keydown",e=>{if(e.key==="Enter")onGo(i.value)});if(live)i.addEventListener("input",()=>onGo(i.value,true));f.append(i,t,g);return f}
const empty=()=>h("p","note warn","Enter a password first. Nothing you type here is stored or sent anywhere except the breach check, which sends only a 5-character hash prefix.");
const V={};
V.analyze=()=>{const r=h("div"),out=h("div");r.append(h("h2",null,"Analyze Password"),h("p","lead","Checks length, character types, entropy, patterns, dictionary and common-password matches, then scores the password out of 100."));
r.append(pwField("Enter password to analyze","Analyze",(v,live)=>{out.replaceChildren();if(!v){if(!live)out.append(empty());return}out.append(dashboard(toBytes(v)))},true),out);return r};
const LEVELS=[["Easy","12 chars, letters and digits",{length:12,useUpper:1,useLower:1,useDigits:1,useSymbols:0,avoidAmbiguous:0}],["Medium","16 chars, all character types",{length:16,useUpper:1,useLower:1,useDigits:1,useSymbols:1,avoidAmbiguous:0}],["Strong","20 chars, all character types",{length:20,useUpper:1,useLower:1,useDigits:1,useSymbols:1,avoidAmbiguous:0}],["Military","24 chars, no look-alike characters",{length:24,useUpper:1,useLower:1,useDigits:1,useSymbols:1,avoidAmbiguous:1}],["Custom","Choose every setting",null]];
V.generate=()=>{const r=h("div"),out=h("div");r.append(h("h2",null,"Generate Password"),h("p","lead","Builds a random password from the selected character types, guarantees one of each type, then shuffles."));
const grp=h("div","opts");LEVELS.forEach((l,i)=>{const lb=h("label"),rd=h("input");rd.type="radio";rd.name="lvl";rd.value=i;if(i===2)rd.checked=true;lb.append(rd,document.createTextNode(l[0]));lb.append(h("small",null,l[1]));grp.append(lb)});
const cu=h("div","custom");cu.hidden=true;const num=(id,l,min,max,v)=>{const lb=h("label",null,l+" "),n=h("input");n.type="number";n.id=id;n.min=min;n.max=max;n.value=v;n.style.width="80px";lb.append(n);return lb};
const chk=(id,l,c)=>{const lb=h("label"),n=h("input");n.type="checkbox";n.id=id;n.checked=c;lb.append(n,document.createTextNode(l));return lb};
cu.append(num("cl","Password length (4-64)",4,64,16),chk("cu","Use uppercase letters",true),chk("cw","Use lowercase letters",true),chk("cd","Use numbers",true),chk("cs","Use symbols",true),chk("ca","Avoid ambiguous characters",false));
grp.addEventListener("change",()=>{cu.hidden=+r.querySelector("input[name=lvl]:checked").value!==4});
const f=h("div","field");f.append(num("cnt","How many passwords? (1-10)",1,10,1));const go=h("button",null,"Generate");go.type="button";f.append(go);
go.onclick=()=>{out.replaceChildren();const i=+r.querySelector("input[name=lvl]:checked").value;let o,notes=[];
if(i<4)o=Object.assign({},LEVELS[i][2]);else{const g=id=>r.querySelector("#"+id);o={length:Math.trunc(+g("cl").value)||16,useUpper:g("cu").checked,useLower:g("cw").checked,useDigits:g("cd").checked,useSymbols:g("cs").checked,avoidAmbiguous:g("ca").checked};notes=validateOpts(o)}
let n=Math.trunc(+r.querySelector("#cnt").value);if(!(n>=1&&n<=10))n=Math.min(10,Math.max(1,n||1));
notes.forEach(t=>out.append(h("p","note warn",t)));
genMany(o,n).forEach((pw,k)=>{const b=h("section","box");b.append(h("h3","bt","GENERATED PASSWORD #"+(k+1)+" ["+LEVELS[i][0].toUpperCase()+"]"));b.append(h("div","pw",pw));
const yn=x=>x?"YES":"NO";b.append(box("SETTINGS",[["LENGTH",String(o.length)],["UPPERCASE",yn(o.useUpper)],["LOWERCASE",yn(o.useLower)],["NUMBERS",yn(o.useDigits)],["SYMBOLS",yn(o.useSymbols)],["AVOID AMBIGUOUS",yn(o.avoidAmbiguous),o.avoidAmbiguous?"c-g":"c-y"]],true));
const ac=h("div","actions"),cp=h("button","ghost","Copy"),an=h("button",null,"Detailed security analysis"),det=h("div");cp.type=an.type="button";
cp.onclick=async()=>{try{await navigator.clipboard.writeText(pw);cp.textContent="Copied"}catch(e){cp.textContent="Copy failed"}setTimeout(()=>cp.textContent="Copy",1500)};
an.onclick=()=>{if(det.firstChild){det.replaceChildren();an.textContent="Detailed security analysis"}else{det.append(dashboard(toBytes(pw)));an.textContent="Hide analysis"}};
ac.append(cp,an);b.append(ac,det);out.append(b)})};
r.append(grp,cu,f,out);return r};
V.breach=()=>{const r=h("div"),out=h("div");r.append(h("h2",null,"Breach Database"),h("p","lead","Checks the Have I Been Pwned Pwned Passwords dataset using k-Anonymity. The password is hashed here with SHA-1 and only the first 5 hash characters are sent. The full password never leaves this device."));
r.append(pwField("Enter password to check","Check exposure",async v=>{out.replaceChildren();if(!v){out.append(empty());return}
const raw=toBytes(v),b=h("div");out.append(b);const res=await hibp(raw);
b.append(h("p","note","ONLINE BREACH REPORT: Have I Been Pwned Security Check"));
b.append(box("PRIVACY PROTECTION",[["FULL PASSWORD","[NEVER TRANSMITTED]","c-g"],["SHA-1 PREFIX",res.prefix,"c-c"],["METHOD","k-Anonymity"]]));
const cs=h("section","box");cs.append(h("h3","bt","CONNECTION STATUS"));b.append(cs);
const steps=["Connecting to HIBP server","Requesting Hash matches","Comparing Hash locally"];
if(res.connected){for(const s of steps)await loadStep(cs,s)}else{for(const s of steps){const d=h("div","row");d.append(h("span","k",s),h("span","v c-r","[FAILED]"));cs.append(d)}
cs.append(h("p","note warn","Could not connect to the Have I Been Pwned API. Please check your internet connection and try again. If this page is shown inside a sandboxed preview, host it on your own site (for example GitHub Pages) so the request can go through."));return}
if(res.found){b.append(box("BREACH RESULT",[["STATUS","[COMPROMISED]","c-r"],["OCCURRENCES",readable(res.count),"c-r"]]));
b.append(listBox("RISK EXPLANATION",["This password appears in "+readable(res.count)+" known breach records.","Attackers may already include it in password lists.","Treat this password as compromised."],false,"c-r"));
b.append(listBox("REQUIRED ACTION",["Change this password immediately on every account where it is currently used."],false,"c-y"))}
else{b.append(box("BREACH RESULT",[["STATUS","[NOT FOUND]","c-g"],["OCCURRENCES","0 known Breach Records","c-g"]]));
b.append(listBox("RISK EXPLANATION",["This Password was not found in the current Breach Database.","This does not guarantee that the password is completely safe.","It may still be weak, reused, or vulnerable to guessing."]));
b.append(listBox("RECOMMENDATION",["Keep it unique, use a Password Manager, and Enable MFA."],false,"c-g"))}}),out);return r};
const ATTACKS=[["Dictionary Attack"],["Hybrid Attack"],["Rainbow Table Attack"],["GPU Brute Force Attack"],["Standard Brute Force Attack"],["Run All Simulations"]];
V.attack=()=>{const r=h("div"),out=h("div");r.append(h("h2",null,"Attack Simulator (Educational)"),h("p","lead","This module demonstrates how common password attacks work. No real systems, accounts, networks, or devices are targeted. It shows animated steps next to the same crack-time estimates used by the analyzer."));
const sel=h("select");sel.setAttribute("aria-label","Select attack");ATTACKS.forEach((a,i)=>{const o=h("option",null,"["+(i+1)+"] "+a[0]);o.value=i;sel.append(o)});
const f=pwField("Enter password to simulate against","Run simulation",async v=>{out.replaceChildren();if(!v){out.append(empty());return}
const raw=toBytes(v),A=analyze(raw),bits=entropyBits(raw),E=crackTimes(bits,A.dict,A.common),sc=score(A,bits),ch=+sel.value,b=h("div");out.append(b);
const head=(n,t,d)=>{const x=h("section","box");x.append(h("h3","bt",n+" "+t),h("p","note",d));b.append(x);return x};
const fin=(x,rows)=>x.append(...rows.map(q=>{const d=h("div","row");d.append(h("span","k",q[0]),h("span","v "+q[2],q[1]));return d}));
const sims={
0:async()=>{const x=head("01","DICTIONARY ATTACK","Testing common passwords, known words, and leaked password lists.");await loadStep(x,"Testing wordlist");const v=A.common||A.dict;
fin(x,v?[["Result","VULNERABLE","c-r"],["Match Found","Yes","c-r"],["Estimated Time",E.dictionary,"c-r"],["Risk Level","CRITICAL","c-r"]]:[["Result","RESISTED","c-g"],["Match Found","No dictionary match","c-g"],["Estimated Time",E.dictionary,""],["Risk Level","LOW","c-g"]])},
1:async()=>{const x=head("02","HYBRID ATTACK","Testing dictionary words with numbers, symbols, capitalization, and common mutations.");await loadStep(x,"Testing mutations");const v=A.dict||A.leet||A.wSuffix;
fin(x,v?[["Result","VULNERABLE","c-r"],["Pattern Found","Predictable mutation","c-r"],["Estimated Time",E.hybrid,"c-r"],["Risk Level","HIGH","c-r"]]:[["Result","RESISTED","c-g"],["Pattern Found","No obvious mutation","c-g"],["Estimated Time",E.hybrid,""],["Risk Level","LOW-MEDIUM","c-c"]])},
2:async()=>{const x=head("03","RAINBOW TABLE ATTACK","Searching precomputed password-hash tables for a matching value.");await loadStep(x,"Searching tables");
fin(x,[["Result","BLOCKED BY SALTING","c-g"],["Vulnerable If","Hash is unsalted","c-y"],["Protection","Unique hash salt","c-g"],["Risk Level","LOW","c-g"]]);x.append(h("p","note","Rainbow tables are ineffective when a modern system stores every password using a unique cryptographic salt."))},
3:async()=>{const x=head("04","GPU BRUTE FORCE ATTACK","Testing possible password combinations using simulated dedicated GPU hardware.");await loadStep(x,"Running GPU rig");const rk=attackRisk(sc);
fin(x,[["Method","GPU combination search",""],["Result","CRACK TIME ESTIMATED","c-y"],["Estimated Time",E.gpu,"c-y"],["Risk Level",rk,riskCls(rk)]])},
4:async()=>{const x=head("05","STANDARD BRUTE FORCE ATTACK","Testing every possible password combination using simulated standard hardware.");await loadStep(x,"Testing combinations");const rk=attackRisk(sc);
fin(x,[["Method","Complete combination search",""],["Result","CRACK TIME ESTIMATED","c-y"],["Estimated Time",E.brute,"c-y"],["Risk Level",rk,riskCls(rk)]])}};
if(ch===5){b.append(h("p","note c-y","ATTACK SIMULATION REPORT"));for(let k=0;k<5;k++)await sims[k]()}else await sims[ch]();
const vr=variety(raw),th=threat(sc);
b.append(box("RESISTANCE SUMMARY",[["Password Length",raw.length+" characters"],["Character Variety",vr+" of 4",vr===4?"c-g":"c-y"],["Fastest Attack",fastName(A),"c-r"],["Fastest Crack Time",fastTime(A,E),"c-y"],["Resistance Score",sc+" / 100",scoreCls(sc)],["Overall Rating",resistLabel(sc),scoreCls(sc)],["Threat Level",th,threatCls(th)]]));
const bar=h("div","bar "+scoreCls(sc));bar.append(document.createElement("i"));bar.firstChild.style.width=sc+"%";b.lastChild.append(bar);
const rc=h("section","box");rc.append(h("h3","bt","SECURITY RECOMMENDATION"));const u=h("ul","list"),li=(t,c)=>u.append(h("li",c,t));
if(raw.length<14)li("Increase the password length to at least 14 characters.","c-y");else li("Your password length provides better resistance against brute-force attacks.","c-g");
if(A.common||A.dict)li("Avoid common words, leaked passwords, names, and dictionary-based passwords.","c-r");
if(A.leet||A.wSuffix)li("Avoid predictable substitutions and weak endings such as names, dates, or repeated numbers.","c-y");
li("Use a unique random password or a long passphrase for every important account.","");li("Enable multi-factor authentication whenever it is available.","c-c");rc.append(u);b.append(rc);
b.append(listBox("EDUCATIONAL NOTE",["Real attackers may combine dictionary, hybrid, and brute-force techniques and run them in parallel.","A password must resist the fastest attack that successfully applies to it.","Password length and true randomness provide stronger protection than predictable complexity tricks."]))});
f.insertBefore(sel,f.lastChild);r.append(f,out);return r};
V.tips=()=>{const r=h("div");r.append(h("h2",null,"Security Tips"),h("p","lead","Practical password safety guidance."),listBox("CORE PROTECTION",["Use at least 12 characters","Mix letters, numbers, and symbols","Avoid names, dates, and dictionary words","Never reuse passwords across accounts","Enable Multi-Factor Authentication"]),
listBox("BEST PRACTICE",["Use a trusted password manager to create and store unique passwords for every account."]));
const b=h("section","box");b.append(h("h3","bt","DID YOU KNOW?"),h("p","note",FACTS[rnd(FACTS.length)]));const n=h("button","ghost","Another fact");n.type="button";n.style.margin="0 12px";n.onclick=()=>b.children[1].textContent=FACTS[rnd(FACTS.length)];b.append(n);r.append(b);return r};
V.about=()=>{const r=h("div");r.append(h("h2",null,"About Password Guardian"),
listBox("PROJECT PROFILE",["Password Guardian is an Educational C++ cybersecurity application designed to Analyze, Generate, Test, and Protect passwords through practical security tools. This website is the web version of the same tool, with the same rules."]),
box("PROJECT INFORMATION",[["Project Name","Password Guardian"],["Project Type","Password Security Tool"],["University","Superior University"],["Program","BS Cyber Security"],["Language","C++ (original) · JavaScript (web version)"],["Developer","Faizan Ahmed"]]),
listBox("PROJECT SCOPE",["The project focuses on password security Awareness, Secure Password creation, Breach Detection, and safe demonstrations of common password Attacks."]),
listBox("CORE TECHNOLOGIES",["C++17: functions, structs, strings, loops, arrays, vectors, file handling, and modular programming.","SHA-1 hashing: a manually implemented hashing algorithm used for privacy-focused breach checking.","Have I Been Pwned API: uses the k-Anonymity model to check breached passwords without sending the complete password.","Console interface: ANSI colors, formatted dashboards, progress bars, and structured security reports (rendered here as web panels).","Network request: the original calls curl; the web version uses fetch against the same range API."]),
listBox("RESPONSIBLE USE",["Intended for cybersecurity education, password-security awareness, authorized security testing, and personal experimentation.","Crack-time estimates are approximations, not guarantees. A password missing from the Pwned Passwords dataset is not proven secure.","Never use attack simulation against accounts or systems you do not own or have explicit permission to test."]));return r};
const NAV=[["analyze","1","Analyze Password"],["generate","2","Generate Password"],["breach","3","Breach Database"],["attack","4","Attack Simulator"],["tips","5","Security Tips"],["about","6","About"]];
function route(){const k=(location.hash||"#analyze").slice(1),key=V[k]?k:"analyze",nav=$("#nav");nav.replaceChildren();
NAV.forEach(n=>{const a=h("a");a.href="#"+n[0];a.append(h("b",null,"["+n[1]+"] "),document.createTextNode(n[2]));if(n[0]===key)a.setAttribute("aria-current","page");nav.append(a)});
const v=$("#view");v.replaceChildren(V[key]())}
$("#tip").append(h("b",null,"Cyber Tip #"+(1+rnd(FACTS.length))+": "),document.createTextNode(FACTS[rnd(FACTS.length)]));
addEventListener("hashchange",route);route();
