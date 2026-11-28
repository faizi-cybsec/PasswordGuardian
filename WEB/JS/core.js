// Analysis engine, entropy, crack-time estimates, scoring, generator, SHA-1 and breach check.
// Ported rule-for-rule from the C++ project.
const DICT=["password","welcome","dragon","monkey","football","baseball","master","shadow","sunshine","princess","login","admin","letmein","freedom","trustno","whatever","starwars","superman","batman","hello","computer","internet","security","system","summer","winter","spring","autumn","iloveyou","flower"];
const KEYB=["qwerty","asdfgh","zxcvbn","qazwsx","1qaz2wsx","poiuyt","lkjhgf","mnbvcx","1234567890","0987654321"];
const NAMES=["james","john","robert","michael","david","william","mary","patricia","jennifer","linda","elizabeth","susan","ahmed","ali","hassan","hussain","usman","bilal","faizan","sara","ayesha","fatima","zainab","hamza","omar","khan"];
const SUFX=["123","1234","12345","01","001","007","69","99","!","!!","!!!","2020","2021","2022","2023","2024","2025"];
const PREF=["admin","test","user","login","pass","root","guest","welcome"];
const SPECIAL="!@#$%^&*()-_=+[]{};:,.<>?/|~";
// The C++ original works on bytes, so the web version does too (UTF-8 bytes as a binary string).
const toBytes=s=>{let r="";for(const x of new TextEncoder().encode(s))r+=String.fromCharCode(x);return r};
const lowerT=s=>s.replace(/[A-Z]/g,c=>String.fromCharCode(c.charCodeAt(0)+32));
const dg=c=>c>="0"&&c<="9";
const anyIn=(t,l)=>l.some(w=>t.includes(w));
const isCommon=l=>COMMON.includes(l);
const isDict=l=>anyIn(l,DICT);
function repChars(p){let r=1;for(let i=1;i<p.length;i++){if(p[i]===p[i-1]){if(++r>=3)return true}else r=1}return false}
function repSyms(p){let r=1;for(let i=1;i<p.length;i++){if(SPECIAL.includes(p[i])&&p[i]===p[i-1]){if(++r>=3)return true}else r=1}return false}
function repWords(l){const n=l.length;for(let c=3;c<=Math.floor(n/2);c++)for(let s=0;s+c*2<=n;s++)if(l.substr(s+c).includes(l.substr(s,c)))return true;return false}
function seqLetters(p){const l=lowerT(p);for(let i=0;i+2<l.length;i++){const a=l.charCodeAt(i),b=l.charCodeAt(i+1),c=l.charCodeAt(i+2);if(a>=97&&a<=122&&b===a+1&&c===b+1)return true}return false}
function seqNums(p){for(let i=0;i+2<p.length;i++){const a=p.charCodeAt(i),b=p.charCodeAt(i+1),c=p.charCodeAt(i+2);if(a>=48&&a<=57&&b===a+1&&c===b+1)return true}return false}
function asc(p){for(let i=0;i+2<p.length;i++){const a=p.charCodeAt(i);if(p.charCodeAt(i+1)===a+1&&p.charCodeAt(i+2)===a+2)return true}return false}
function desc(p){for(let i=0;i+2<p.length;i++){const a=p.charCodeAt(i);if(p.charCodeAt(i+1)===a-1&&p.charCodeAt(i+2)===a-2)return true}return false}
function hasYear(p){for(let i=0;i+3<p.length;i++){const s=p.substr(i,4);if(/^[0-9]{4}$/.test(s)){const y=+s;if(y>=1990&&y<=2035)return true}}return false}
function hasEmail(p){const a=p.indexOf("@");if(a<=0)return false;const d=p.indexOf(".",a);if(d<0)return false;return d-a>=2&&p.length-d>=3}
function hasPhone(p){let n=0;for(const ch of p){if(dg(ch)){if(++n>=10)return true}else if("+- ()".includes(ch)){}else n=0}return false}
function validDate(d,m,y){if(y<1900||y>2035||m<1||m>12)return false;let n;if(m===2)n=(y%400===0||(y%4===0&&y%100!==0))?29:28;else n=[4,6,9,11].includes(m)?30:31;return d>=1&&d<=n}
function hasDob(p){for(let i=0;i<p.length;i++){if(i+7<p.length){const s=p.substr(i,8);if(/^[0-9]{8}$/.test(s)&&validDate(+s.substr(0,2),+s.substr(2,2),+s.substr(4,4)))return true}
if(i+5<p.length){const s=p.substr(i,6);if(/^[0-9]{6}$/.test(s)){const sy=+s.substr(4,2);if(validDate(+s.substr(0,2),+s.substr(2,2),sy<=35?2000+sy:1900+sy))return true}}}return false}
function unLeet(p){return p.replace(/[@4]/g,"a").replace(/0/g,"o").replace(/1/g,"i").replace(/3/g,"e").replace(/[5$]/g,"s").replace(/7/g,"t")}
function analyze(raw){
const p=raw,l=lowerT(p),A={password:p,length:p.length,upper:0,lower:0,digit:0,special:0};
for(const ch of p){if(ch>="A"&&ch<="Z")A.upper++;else if(ch>="a"&&ch<="z")A.lower++;else if(dg(ch))A.digit++;else if(ch!==" ")A.special++}
A.unique=new Set(p).size;A.diversity=A.length>0?A.unique/A.length*100:0;
A.common=isCommon(l);A.dict=isDict(l);A.keyboard=anyIn(l,KEYB);A.repChars=repChars(p);A.repWords=repWords(l);
A.seqL=seqLetters(p);A.seqN=seqNums(p);A.asc=asc(p);A.desc=desc(p);A.year=hasYear(p);A.name=anyIn(l,NAMES);
A.email=hasEmail(p);A.phone=hasPhone(p);A.dob=hasDob(p);A.spaces=p.includes(" ");A.unicode=[...p].some(c=>c.charCodeAt(0)>127);
A.repSyms=repSyms(p);
if(A.dict)A.leet=false;else{const u=lowerT(unLeet(l));A.leet=isDict(u)||isCommon(u)}
A.wSuffix=!A.common&&SUFX.some(s=>l.length>=s.length&&l.endsWith(s));
A.wPrefix=!A.common&&PREF.some(s=>l.length>=s.length&&l.startsWith(s));
return A}
function poolSize(p){let n=0;if(/[a-z]/.test(p))n+=26;if(/[A-Z]/.test(p))n+=26;if(/[0-9]/.test(p))n+=10;if([...p].some(c=>SPECIAL.includes(c)))n+=32;return n}
function entropyBits(p){if(!p.length)return 0;return Math.log2(poolSize(p)||1)*p.length}
function complexity(b){return b<28?"Very Low":b<36?"Low":b<60?"Medium":b<80?"High":"Very High"}
function searchSpace(b){const e=b*Math.log10(2),w=Math.trunc(e);return Math.pow(10,e-w).toFixed(2)+" x 10^"+w}
function fmtDur(s){if(s<1)return"Instantly";const f=x=>x.toFixed(1);
if(s<60)return f(s)+" seconds";if(s<3600)return f(s/60)+" minutes";if(s<86400)return f(s/3600)+" hours";if(s<31536000)return f(s/86400)+" days";
const y=s/31536000;if(y<1e3)return f(y)+" years";if(y<1e6)return f(y/1e3)+" thousand years";if(y<1e9)return f(y/1e6)+" million years";
if(y<1e12)return f(y/1e9)+" billion years";if(y<1e15)return f(y/1e12)+" trillion years";if(y<1e18)return f(y/1e15)+" quadrillion years";return"PRACTICALLY IMPOSSIBLE"}
function crackTimes(bits,dict,common){const avg=Math.pow(2,bits)/2,E={};
E.online=fmtDur(avg/10);E.offline=fmtDur(avg/1e9);E.gpu=fmtDur(avg/1e10);
E.dictionary=common?"Instantly (found in common password list)":dict?"Seconds (based on a known dictionary word)":"No direct dictionary match";
E.hybrid=(dict||common)?"Minutes (dictionary word with simple mutations)":fmtDur(avg/1e7);E.brute=fmtDur(avg/1e9);return E}
function score(A,bits){let s=0;if(A.length>=8)s+=8;if(A.length>=12)s+=6;if(A.length>=16)s+=6;s+=A.diversity/100*15;
if(A.upper>0)s+=5;if(A.lower>0)s+=5;if(A.digit>0)s+=5;if(A.special>0)s+=5;s+=Math.min(bits/3.2,25);
if(A.common)s-=40;if(A.dict)s-=20;if(A.leet)s-=10;if(A.keyboard)s-=15;if(A.repChars)s-=8;if(A.repWords)s-=8;if(A.seqL)s-=8;if(A.seqN)s-=8;
if(A.repSyms)s-=5;if(A.year)s-=5;if(A.name)s-=8;if(A.email)s-=10;if(A.phone)s-=8;if(A.dob)s-=8;if(A.wSuffix)s-=5;if(A.wPrefix)s-=5;if(A.length<8)s-=15;
s=Math.max(0,Math.min(100,s));return Math.trunc(s+0.5)}
const grade=s=>s>=95?"A+":s>=85?"A":s>=70?"B":s>=55?"C":s>=40?"D":"F";
const strength=s=>s>=85?"Very Strong":s>=70?"Strong":s>=50?"Fair":s>=30?"Weak":"Very Weak";
const threat=s=>s>=85?"SAFE":s>=70?"LOW":s>=50?"MEDIUM":s>=30?"HIGH":"CRITICAL";
const threatCls=t=>t==="SAFE"?"c-g":t==="LOW"?"c-c":t==="MEDIUM"?"c-y":"c-r";
const scoreCls=s=>s<40?"c-r":s<70?"c-y":"c-g";
function timeCls(t){if(/Instant|Seconds|seconds|Minutes|minutes/.test(t))return"c-r";if(/Hours|hours|Days|days/.test(t))return"c-y";if(/Years|years/.test(t))return"c-g";return"c-c"}
function explanations(A,bits){const out=[];
const mixed=A.upper>0&&A.lower>0&&A.digit>0&&A.special>0,personal=A.name||A.year||A.dob||A.phone,pattern=A.keyboard||A.seqL||A.seqN||A.repChars||A.repWords;
if(A.common)return["Matches an entry in the built-in common-password list.","A common dictionary word is highly vulnerable to automated guessing.","Replace this password completely instead of modifying it."];
let pos="",weak="",con="";
if(bits>=60&&mixed&&A.diversity>=70)pos="Strong entropy, character variety, and uniqueness detected.";
else if(mixed)pos="Good character variety using uppercase, lowercase, numbers, and symbols.";
else if(A.diversity>=70)pos="High character uniqueness reduces repeated-character weakness.";
if(A.dict)weak="Contains a dictionary word targeted by automated attacks.";
else if(A.leet)weak="Uses predictable character substitutions recognized by password crackers.";
else if(personal)weak="Contains personal information that may enable targeted guessing.";
else if(A.keyboard)weak="Contains a keyboard pattern commonly tested during password attacks.";
else if(A.seqL||A.seqN)weak="Contains predictable sequential characters.";
else if(A.repChars||A.repWords)weak="Contains repeated characters or repeated text patterns.";
else if(A.length<12)weak="Password length is below the recommended 12-character minimum.";
else if(bits<36)weak="Low entropy indicates limited unpredictability.";
else weak="No common-password or obvious predictable pattern was detected.";
if(A.dict||A.leet)con="Vulnerable to dictionary and hybrid password attacks.";
else if(personal)con="Brute-force resistance may be high, but targeted guessing remains a risk.";
else if(pattern)con="Predictable patterns reduce security despite the calculated entropy.";
else if(A.length<12)con="Increasing the length would significantly improve overall resistance.";
else if(bits>=60&&mixed&&A.diversity>=70)con="No major weaknesses were found by the local password analysis.";
else con="Additional length and character variety would improve security.";
if(pos)out.push(pos);if(weak)out.push(weak);if(con)out.push(con);return out}
function recommendations(A){const r=[],add=m=>{if(r.length<6)r.push(m)};
if(A.common){add("Replace this commonly used password immediately");add("Avoid using a single dictionary word as your password");if(A.length<12)add("Increase password length to at least 12 characters");add("Use unrelated random words or a randomly generated password");return r}
if(A.dict)add("Replace dictionary words with random combinations");
if(A.name||A.year||A.dob||A.phone||A.email)add("Remove personal identifiers such as names, dates, or phone numbers");
if(A.keyboard||A.seqL||A.seqN)add("Remove keyboard patterns and sequential characters");
if(A.repChars||A.repWords)add("Replace repeated characters or repeated text patterns");
if(A.leet)add("Avoid predictable substitutions such as @ for A or 0 for O");
if(A.wPrefix||A.wSuffix)add("Remove predictable prefixes, suffixes, or number endings");
if(A.length<12)add("Increase password length to at least 12 characters");
if(A.upper===0)add("Add at least one uppercase letter");if(A.lower===0)add("Add at least one lowercase letter");
if(A.digit===0)add("Add at least one number");if(A.special===0)add("Add at least one special symbol");
if(!r.length)add("No immediate password-specific improvements are required");return r}
function patterns(A){const p=[];if(A.keyboard)p.push("KEYBOARD");if(A.seqL||A.seqN)p.push("SEQUENTIAL");if(A.repChars||A.repWords)p.push("REPEATED");
if(A.name)p.push("NAME");if(A.year)p.push("YEAR");if(A.email)p.push("EMAIL");if(A.phone)p.push("PHONE");if(A.dob)p.push("DOB");if(A.leet)p.push("LEET");
if(A.wPrefix||A.wSuffix)p.push("WEAK AFFIX");return p.length?p.map(x=>"["+x+"]").join(" "):"[NONE]"}
// Generator (same technique as the original: pool, one guaranteed char per type, fill, shuffle). Uses the browser CSPRNG.
const rnd=n=>{const lim=Math.floor(4294967296/n)*n,a=new Uint32Array(1);do crypto.getRandomValues(a);while(a[0]>=lim);return a[0]%n};
function genOne(o){let U="ABCDEFGHIJKLMNOPQRSTUVWXYZ",L="abcdefghijklmnopqrstuvwxyz",D="0123456789",S=SPECIAL;
if(o.avoidAmbiguous){const rm=s=>s.split("").filter(c=>!"0O1lI".includes(c)).join("");U=rm(U);L=rm(L);D=rm(D);S=rm(S)}
let pool="";const g=[],pick=s=>s[rnd(s.length)];
if(o.useUpper&&U){pool+=U;g.push(pick(U))}if(o.useLower&&L){pool+=L;g.push(pick(L))}
if(o.useDigits&&D){pool+=D;g.push(pick(D))}if(o.useSymbols&&S){pool+=S;g.push(pick(S))}
if(!pool){pool=L;g.push(pick(L))}
const a=[];for(let i=0;i<o.length;i++)a.push(pool[rnd(pool.length)]);
for(let i=0;i<g.length&&i<a.length;i++)a[i]=g[i];
for(let i=a.length-1;i>0;i--){const j=rnd(i+1);[a[i],a[j]]=[a[j],a[i]]}return a.join("")}
function genMany(o,n){const out=[];while(out.length<n){const x=genOne(o);if(!out.includes(x))out.push(x)}return out}
function validateOpts(o){const notes=[];let n=[o.useUpper,o.useLower,o.useDigits,o.useSymbols].filter(Boolean).length;
if(n===0){notes.push("No character type was selected. Lowercase letters were enabled automatically.");o.useLower=true;n=1}
if(o.length<4){notes.push("Minimum password length is 4 characters.");o.length=4}
if(o.length>64){notes.push("Maximum password length is 64 characters.");o.length=64}
if(o.length<n){notes.push("The selected length is too short for all enabled types. Length changed to "+n+".");o.length=n}return notes}
// SHA-1, hand-written as in the original (no crypto library; works on file:// pages too).
function sha1(s){const rl=(v,b)=>(v<<b)|(v>>>(32-b)),m=[];for(let i=0;i<s.length;i++)m.push(s.charCodeAt(i));
const bl=s.length*8;m.push(0x80);while(m.length%64!==56)m.push(0);const hi=Math.floor(bl/4294967296),lo=bl>>>0;
for(let i=3;i>=0;i--)m.push((hi>>>(i*8))&255);for(let i=3;i>=0;i--)m.push((lo>>>(i*8))&255);
let h0=0x67452301,h1=0xEFCDAB89|0,h2=0x98BADCFE|0,h3=0x10325476,h4=0xC3D2E1F0|0;const w=new Array(80);
for(let c=0;c<m.length;c+=64){for(let i=0;i<16;i++)w[i]=(m[c+i*4]<<24)|(m[c+i*4+1]<<16)|(m[c+i*4+2]<<8)|m[c+i*4+3];
for(let i=16;i<80;i++)w[i]=rl(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
let a=h0,b=h1,cc=h2,d=h3,e=h4;
for(let i=0;i<80;i++){let f,k;if(i<20){f=(b&cc)|(~b&d);k=0x5A827999}else if(i<40){f=b^cc^d;k=0x6ED9EBA1}else if(i<60){f=(b&cc)|(b&d)|(cc&d);k=0x8F1BBCDC|0}else{f=b^cc^d;k=0xCA62C1D6|0}
const t=(rl(a,5)+f+e+k+w[i])|0;e=d;d=cc;cc=rl(b,30);b=a;a=t}
h0=(h0+a)|0;h1=(h1+b)|0;h2=(h2+cc)|0;h3=(h3+d)|0;h4=(h4+e)|0}
return[h0,h1,h2,h3,h4].map(x=>(x>>>0).toString(16).padStart(8,"0")).join("").toUpperCase()}
const fmtNum=n=>Number(n).toLocaleString("en-US");
function readable(n){let v=n,u="";if(n>=1e12){v=n/1e12;u="trillion"}else if(n>=1e9){v=n/1e9;u="billion"}else if(n>=1e6){v=n/1e6;u="million"}else if(n>=1e3){v=n/1e3;u="thousand"}else return fmtNum(n);
let s=v.toFixed(2);s=s.replace(/0+$/,"").replace(/\.$/,"");return s+" "+u+" ("+fmtNum(n)+")"}
async function hibp(raw){const full=sha1(raw),R={connected:false,found:false,count:0,prefix:full.slice(0,5),suffix:full.slice(5)};
try{const res=await fetch("https://api.pwnedpasswords.com/range/"+R.prefix);if(!res.ok)return R;const t=await res.text();if(!t.trim())return R;R.connected=true;
for(let line of t.split("\n")){line=line.replace(/\r$/,"");const c=line.indexOf(":");if(c>=0&&line.slice(0,c)===R.suffix){R.found=true;R.count=parseInt(line.slice(c+1),10);break}}}catch(e){}return R}
// Attack simulator helpers
const resistLabel=s=>s>=85?"Very High":s>=70?"High":s>=50?"Moderate":s>=30?"Low":"Very Low";
const attackRisk=s=>s>=85?"LOW":s>=70?"LOW-MEDIUM":s>=50?"MEDIUM":s>=30?"HIGH":"CRITICAL";
const riskCls=r=>r==="LOW"?"c-g":r==="LOW-MEDIUM"?"c-c":r==="MEDIUM"?"c-y":"c-r";
function variety(p){let u=0,l=0,d=0,s=0;for(const ch of p){if(ch>="A"&&ch<="Z")u=1;else if(ch>="a"&&ch<="z")l=1;else if(dg(ch))d=1;else s=1}return u+l+d+s}
const fastName=A=>(A.common||A.dict)?"Dictionary Attack":(A.leet||A.wSuffix)?"Hybrid Attack":"GPU Brute Force";
const fastTime=(A,E)=>(A.common||A.dict)?E.dictionary:(A.leet||A.wSuffix)?E.hybrid:E.gpu;
