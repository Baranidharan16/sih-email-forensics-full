"""Public, server-rendered pages for Google OAuth brand verification.

Google's verification crawler needs, WITHOUT logging in and WITHOUT running
JavaScript:
  * a home page that explains the app, uses the same app name as the OAuth
    consent screen and links to the privacy policy,
  * a privacy policy that fully describes how Google user data is handled,
  * (optionally) a Search Console ownership meta tag.

These routes are plain HTML so they respond instantly and are fully readable
by bots. The React app still owns every other route (/login, /dashboard ...).

Env:
  APP_PUBLIC_NAME             name shown on the pages — must match the OAuth
                              consent screen "App name" exactly (default MailShield)
  GOOGLE_SITE_VERIFICATION    content value of the Search Console HTML-tag method
  CONTACT_EMAIL               public contact / privacy e-mail
"""
from __future__ import annotations

import html
import os
from datetime import date

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter(include_in_schema=False)

APP = os.getenv("APP_PUBLIC_NAME", "MailShield")
CONTACT = os.getenv("CONTACT_EMAIL", "baranidharanboopathy66@gmail.com")
UPDATED = os.getenv("POLICY_LAST_UPDATED", "27 September 2026")

CSS = """
*{box-sizing:border-box}body{margin:0;font-family:Arial,Helvetica,sans-serif;color:#1d2433;background:#fbfaf8;line-height:1.6}
a{color:#b9301f}header,footer{background:#fff;border-bottom:1px solid #e7e3dd}footer{border-top:1px solid #e7e3dd;border-bottom:0;margin-top:48px}
.wrap{max-width:980px;margin:0 auto;padding:18px 20px}.nav{display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.brand{font-weight:700;font-size:20px;color:#1d2433;text-decoration:none;margin-right:auto}.brand span{color:#b9301f}
.btn{display:inline-block;background:#b9301f;color:#fff;text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:700}
.btn.o{background:#fff;color:#1d2433;border:1px solid #cfc9c0}
h1{font-size:34px;line-height:1.2;margin:34px 0 12px}h2{font-size:21px;margin:30px 0 8px}h3{font-size:16px;margin:0 0 4px}
.lead{font-size:18px;color:#4a4f5c}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-top:16px}
.card{background:#fff;border:1px solid #e7e3dd;border-radius:10px;padding:16px}.card p{margin:0;color:#4a4f5c;font-size:14px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:14px}td,th{border:1px solid #e7e3dd;padding:8px 10px;text-align:left;vertical-align:top}
th{background:#f3f0ec}.note{background:#fff7e6;border:1px solid #f0d9a8;border-radius:8px;padding:12px 14px;font-size:14px}
small,.muted{color:#6b7080}
"""


_ENTRY_HEAD_STYLE = r"""
<style id="ms-entry-style">
.ms-entry-overlay{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;overflow:hidden;perspective:1100px;background:radial-gradient(circle at 50% 46%,#1c090e 0%,#0d0508 50%,#040204 100%);color:#fff;font-family:"Inter",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;user-select:none;-webkit-font-smoothing:antialiased;animation:ms-entry-overlay-lifecycle 5000ms cubic-bezier(.22,1,.36,1) forwards}
.ms-entry-overlay--releasing{pointer-events:none}
.ms-entry-grid{position:absolute;inset:-4%;background-image:linear-gradient(to right,rgba(239,68,68,.085) 1px,transparent 1px),linear-gradient(to bottom,rgba(239,68,68,.085) 1px,transparent 1px),linear-gradient(to right,rgba(255,255,255,.045) 1px,transparent 1px),linear-gradient(to bottom,rgba(255,255,255,.045) 1px,transparent 1px);background-size:44px 44px,44px 44px,220px 220px,220px 220px;background-position:center center;-webkit-mask-image:radial-gradient(ellipse 74% 68% at 50% 50%,#000 18%,transparent 82%);mask-image:radial-gradient(ellipse 74% 68% at 50% 50%,#000 18%,transparent 82%);opacity:0;will-change:transform,opacity;animation:ms-entry-grid-lifecycle 4800ms cubic-bezier(.22,1,.36,1) forwards}
.ms-entry-grid-3d{position:absolute;left:-30%;right:-30%;bottom:-22%;height:62%;background-image:linear-gradient(to right,rgba(239,68,68,.16) 1px,transparent 1px),linear-gradient(to bottom,rgba(255,255,255,.09) 1px,transparent 1px);background-size:56px 56px;transform-origin:50% 100%;transform:rotateX(68deg) translateZ(0);-webkit-mask-image:linear-gradient(to top,rgba(0,0,0,.9) 10%,transparent 92%);mask-image:linear-gradient(to top,rgba(0,0,0,.9) 10%,transparent 92%);opacity:0;pointer-events:none;will-change:transform,opacity;animation:ms-entry-grid-3d-lifecycle 4700ms cubic-bezier(.22,1,.36,1) forwards}
.ms-entry-ambient-glow{position:absolute;width:min(78vw,660px);height:min(78vw,660px);border-radius:50%;background:radial-gradient(circle,rgba(220,38,38,.2) 0%,rgba(255,255,255,.045) 36%,transparent 72%);opacity:0;pointer-events:none;will-change:transform,opacity;animation:ms-entry-ambient-lifecycle 4800ms ease-in-out forwards}
.ms-entry-particles{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;transform-style:preserve-3d;pointer-events:none}
.ms-entry-particle{position:absolute;width:var(--ms-size,3px);height:var(--ms-size,3px);border-radius:9999px;background-color:var(--ms-color,#ef4444);box-shadow:0 0 9px var(--ms-color,#ef4444);opacity:0;will-change:transform,opacity;animation:ms-entry-particle-converge var(--ms-dur,1100ms) cubic-bezier(.16,1,.3,1) var(--ms-delay,0ms) forwards}
.ms-entry-radar-layer{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;transform-style:preserve-3d;pointer-events:none}
.ms-entry-radar-wave{position:absolute;width:clamp(220px,48vw,440px);height:clamp(220px,48vw,440px);border-radius:50%;border:1.25px solid rgba(239,68,68,.56);box-shadow:0 0 22px rgba(220,38,38,.2) inset,0 0 10px rgba(255,255,255,.08);opacity:0;will-change:transform,opacity}
.ms-entry-radar-wave--1{animation:ms-entry-radar-pulse-3d 1180ms cubic-bezier(.16,1,.3,1) 60ms forwards}
.ms-entry-radar-wave--2{border-color:rgba(255,255,255,.44);animation:ms-entry-radar-pulse-flat 1180ms cubic-bezier(.16,1,.3,1) 300ms forwards}
.ms-entry-radar-wave--3{border-color:rgba(248,113,113,.38);animation:ms-entry-radar-pulse-3d 1180ms cubic-bezier(.16,1,.3,1) 560ms forwards}
.ms-entry-stage{position:relative;z-index:2;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:1.5rem;text-align:center;transform-style:preserve-3d;will-change:transform,opacity;animation:ms-entry-stage-exit 850ms cubic-bezier(.4,0,.2,1) 4000ms forwards}
.ms-entry-emblem-wrap{position:relative;width:clamp(195px,39vw,256px);height:clamp(195px,39vw,256px);display:flex;align-items:center;justify-content:center;perspective:950px;transform-style:preserve-3d;transform:translateY(42px);will-change:transform;animation:ms-entry-emblem-lift 650ms cubic-bezier(.22,1,.36,1) 2850ms forwards}
.ms-entry-core-glow{position:absolute;width:78%;height:78%;border-radius:50%;background:radial-gradient(circle,rgba(255,255,255,.16) 0%,rgba(239,68,68,.34) 36%,rgba(185,28,28,.18) 62%,transparent 76%);filter:blur(11px);opacity:0;transform:scale(.72);will-change:transform,opacity;animation:ms-entry-core-glow 2200ms cubic-bezier(.22,1,.36,1) 1950ms forwards}
.ms-entry-gyro-stage{position:absolute;inset:-12%;transform-style:preserve-3d;pointer-events:none}
.ms-entry-gyro-plane{position:absolute;inset:0;border-radius:50%;opacity:0;will-change:transform,opacity}
.ms-entry-gyro-plane--a{border:1.5px solid rgba(239,68,68,.52);border-top-color:rgba(255,255,255,.92);border-right-color:rgba(248,113,113,.72);box-shadow:0 0 14px rgba(239,68,68,.25);animation:ms-entry-gyro-a 1650ms cubic-bezier(.25,.46,.45,.94) 1980ms forwards}
.ms-entry-gyro-plane--b{inset:8%;border:1px dashed rgba(255,255,255,.5);border-bottom-color:rgba(239,68,68,.85);animation:ms-entry-gyro-b 1650ms cubic-bezier(.25,.46,.45,.94) 2040ms forwards}
.ms-entry-network-svg{position:absolute;inset:-14%;width:128%;height:128%;overflow:visible;pointer-events:none}
.ms-entry-net-line{fill:none;stroke:url(#msEntryNetGrad);stroke-width:1.3;stroke-linecap:round;stroke-dasharray:100;stroke-dashoffset:100;opacity:0;animation:ms-entry-net-draw 650ms cubic-bezier(.22,1,.36,1) 2000ms forwards}
.ms-entry-net-line--delayed{animation-delay:2140ms}
.ms-entry-net-node{fill:#fff;filter:drop-shadow(0 0 4px rgba(239,68,68,.9));opacity:0;transform-box:fill-box;transform-origin:center;animation:ms-entry-node-appear 450ms ease-out 2400ms forwards}
.ms-entry-net-node--delayed{fill:#f87171;animation-delay:2520ms}
.ms-entry-orbit-track{fill:none;stroke:rgba(255,255,255,.2);stroke-width:1;stroke-dasharray:3 6;opacity:0;transform-box:fill-box;transform-origin:center;animation:ms-entry-fade-in-out 1800ms ease-out 1980ms forwards,ms-entry-orbit-spin-ccw 6000ms linear 1980ms infinite}
.ms-entry-orbit-arc{fill:none;stroke:url(#msEntryArcGrad);stroke-width:2.2;stroke-linecap:round;stroke-dasharray:112 420;opacity:0;transform-box:fill-box;transform-origin:center;animation:ms-entry-fade-in-out 1650ms ease-in-out 2000ms forwards,ms-entry-orbit-spin-cw 1350ms cubic-bezier(.45,.05,.55,.95) 2000ms forwards}
.ms-entry-shield-3d{position:relative;z-index:2;width:62%;height:62%;display:flex;align-items:center;justify-content:center;transform-style:preserve-3d;will-change:transform;animation:ms-entry-shield-3d-enter 1850ms cubic-bezier(.22,1,.36,1) 1000ms forwards}
.ms-entry-shield-svg{width:100%;height:100%;overflow:visible;filter:drop-shadow(0 0 14px rgba(239,68,68,.35))}
.ms-entry-shield-fill{fill:url(#msEntryShieldFillGrad);opacity:0;animation:ms-entry-simple-fade-in 520ms ease-out 1420ms forwards}
.ms-entry-shield-outer{fill:none;stroke:url(#msEntryShieldStrokeGrad);stroke-width:2.6;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:100;stroke-dashoffset:100;animation:ms-entry-stroke-draw 760ms cubic-bezier(.22,1,.36,1) 1000ms forwards}
.ms-entry-shield-inner{fill:none;stroke:rgba(255,255,255,.45);stroke-width:1.1;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:100;stroke-dashoffset:100;animation:ms-entry-stroke-draw 640ms cubic-bezier(.22,1,.36,1) 1180ms forwards}
.ms-entry-envelope-fill{fill:rgba(255,255,255,.08);opacity:0;animation:ms-entry-simple-fade-in 400ms ease-out 1650ms forwards}
.ms-entry-envelope-box{fill:none;stroke:#fff;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:100;stroke-dashoffset:100;animation:ms-entry-stroke-draw 480ms cubic-bezier(.22,1,.36,1) 1320ms forwards}
.ms-entry-envelope-flap{fill:none;stroke:#fca5a5;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:100;stroke-dashoffset:100;animation:ms-entry-stroke-draw 420ms cubic-bezier(.22,1,.36,1) 1500ms forwards}
.ms-entry-scan-beam{opacity:0;will-change:transform,opacity;animation:ms-entry-scan-sweep 740ms cubic-bezier(.4,0,.2,1) 1420ms forwards}
.ms-entry-sheen{opacity:0;will-change:transform,opacity;animation:ms-entry-sheen-pass 780ms cubic-bezier(.22,1,.36,1) 2320ms forwards}
.ms-entry-brand{margin-top:.75rem;display:flex;flex-direction:column;align-items:center;perspective:700px}
.ms-entry-title{margin:0;font-size:clamp(1.85rem,4.4vw,2.85rem);font-weight:700;line-height:1.1;letter-spacing:-.025em;opacity:0;transform:rotateX(18deg) translateY(14px);transform-origin:50% 100%;will-change:transform,opacity;animation:ms-entry-brand-in-3d 640ms cubic-bezier(.22,1,.36,1) 3000ms forwards}
.ms-entry-title-mail{color:#fff;text-shadow:0 0 18px rgba(255,255,255,.2)}
.ms-entry-title-shield{background:linear-gradient(135deg,#fff 0%,#fca5a5 32%,#ef4444 72%,#dc2626 100%);-webkit-background-clip:text;background-clip:text;color:transparent}
.ms-entry-divider{width:clamp(128px,28vw,196px);height:1.5px;margin:.65rem 0 .7rem;background:linear-gradient(90deg,transparent 0%,rgba(239,68,68,.85) 28%,rgba(255,255,255,.95) 50%,rgba(239,68,68,.85) 72%,transparent 100%);opacity:0;transform:scaleX(.12);will-change:transform,opacity;animation:ms-entry-divider-expand 520ms cubic-bezier(.22,1,.36,1) 3180ms forwards}
.ms-entry-tagline{margin:0;font-family:"IBM Plex Mono",ui-monospace,"SFMono-Regular",Menlo,monospace;font-size:clamp(.76rem,1.6vw,.94rem);font-weight:500;letter-spacing:.16em;color:#f1f5f9;text-shadow:0 0 16px rgba(239,68,68,.26);opacity:0;transform:translateY(8px);will-change:transform,opacity;animation:ms-entry-tagline-in 560ms cubic-bezier(.22,1,.36,1) 3340ms forwards}
@keyframes ms-entry-overlay-lifecycle{0%,84%{opacity:1}100%{opacity:0}}
@keyframes ms-entry-grid-lifecycle{0%{opacity:0;transform:scale(1.03)}14%{opacity:1;transform:scale(1.015)}82%{opacity:.85;transform:scale(1)}100%{opacity:0;transform:scale(.99)}}
@keyframes ms-entry-grid-3d-lifecycle{0%{opacity:0;transform:rotateX(74deg) translateY(28px)}18%{opacity:.72;transform:rotateX(68deg) translateY(0)}82%{opacity:.6;transform:rotateX(66deg) translateY(-12px)}100%{opacity:0;transform:rotateX(64deg) translateY(-20px)}}
@keyframes ms-entry-ambient-lifecycle{0%{opacity:0;transform:scale(.85)}20%{opacity:.88;transform:scale(1)}80%{opacity:1;transform:scale(1.05)}100%{opacity:0;transform:scale(1.08)}}
@keyframes ms-entry-particle-converge{0%{opacity:0;transform:translate3d(var(--ms-x),var(--ms-y),var(--ms-z,0px)) scale(.35)}22%{opacity:.95}82%{opacity:.8;transform:translate3d(calc(var(--ms-x) * .12),calc(var(--ms-y) * .12),18px) scale(.95)}100%{opacity:0;transform:translate3d(0,0,0) scale(.2)}}
@keyframes ms-entry-radar-pulse-3d{0%{opacity:0;transform:rotateX(58deg) scale(.14)}24%{opacity:.78}100%{opacity:0;transform:rotateX(58deg) scale(1.95)}}
@keyframes ms-entry-radar-pulse-flat{0%{opacity:0;transform:scale(.14)}24%{opacity:.52}100%{opacity:0;transform:scale(1.75)}}
@keyframes ms-entry-emblem-lift{0%{transform:translateY(42px)}100%{transform:translateY(0)}}
@keyframes ms-entry-shield-3d-enter{0%{transform:rotateY(-28deg) rotateX(14deg) scale(.9)}42%{transform:rotateY(8deg) rotateX(-5deg) scale(1.02)}72%{transform:rotateY(-3deg) rotateX(2deg) scale(1.01)}100%{transform:rotateY(0deg) rotateX(0deg) scale(1)}}
@keyframes ms-entry-core-glow{0%{opacity:0;transform:scale(.72)}36%{opacity:1;transform:scale(1.06)}82%{opacity:.94;transform:scale(1)}100%{opacity:.28;transform:scale(.96)}}
@keyframes ms-entry-gyro-a{0%{opacity:0;transform:rotateX(70deg) rotateY(22deg) rotateZ(0deg) scale(.72)}18%{opacity:.9;transform:rotateX(68deg) rotateY(20deg) rotateZ(80deg) scale(1)}82%{opacity:.85;transform:rotateX(68deg) rotateY(20deg) rotateZ(310deg) scale(1)}100%{opacity:0;transform:rotateX(68deg) rotateY(20deg) rotateZ(380deg) scale(1.06)}}
@keyframes ms-entry-gyro-b{0%{opacity:0;transform:rotateX(66deg) rotateY(-24deg) rotateZ(0deg) scale(.76)}18%{opacity:.85;transform:rotateX(66deg) rotateY(-24deg) rotateZ(-70deg) scale(1)}82%{opacity:.8;transform:rotateX(66deg) rotateY(-24deg) rotateZ(-290deg) scale(1)}100%{opacity:0;transform:rotateX(66deg) rotateY(-24deg) rotateZ(-360deg) scale(1.05)}}
@keyframes ms-entry-stroke-draw{0%{stroke-dashoffset:100}100%{stroke-dashoffset:0}}
@keyframes ms-entry-simple-fade-in{0%{opacity:0}100%{opacity:1}}
@keyframes ms-entry-scan-sweep{0%{opacity:0;transform:translateY(-28px)}18%{opacity:1}82%{opacity:1}100%{opacity:0;transform:translateY(58px)}}
@keyframes ms-entry-sheen-pass{0%{opacity:0;transform:translateX(-85px)}25%{opacity:.7}80%{opacity:.55}100%{opacity:0;transform:translateX(95px)}}
@keyframes ms-entry-net-draw{0%{opacity:0;stroke-dashoffset:100}20%{opacity:.9}100%{opacity:.82;stroke-dashoffset:0}}
@keyframes ms-entry-node-appear{0%{opacity:0;transform:scale(.2)}70%{opacity:1;transform:scale(1.3)}100%{opacity:.95;transform:scale(1)}}
@keyframes ms-entry-fade-in-out{0%{opacity:0}20%{opacity:1}78%{opacity:.95}100%{opacity:0}}
@keyframes ms-entry-orbit-spin-cw{0%{transform:rotate(-35deg)}100%{transform:rotate(325deg)}}
@keyframes ms-entry-orbit-spin-ccw{0%{transform:rotate(0deg)}100%{transform:rotate(-180deg)}}
@keyframes ms-entry-brand-in-3d{0%{opacity:0;transform:rotateX(18deg) translateY(14px)}100%{opacity:1;transform:rotateX(0deg) translateY(0)}}
@keyframes ms-entry-tagline-in{0%{opacity:0;transform:translateY(8px)}100%{opacity:1;transform:translateY(0)}}
@keyframes ms-entry-divider-expand{0%{opacity:0;transform:scaleX(.12)}100%{opacity:1;transform:scaleX(1)}}
@keyframes ms-entry-stage-exit{0%{opacity:1;transform:translateZ(0) scale(1)}100%{opacity:0;transform:translateZ(36px) scale(1.03)}}
@media (prefers-reduced-motion:reduce){.ms-entry-overlay,.ms-entry-overlay *{animation:none !important;transition:none !important}}
</style>"""

_ENTRY_BODY_SCRIPT = r"""<script>(function(){
var K="mailshield_entry_animation_seen";
try{
  if(window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches)return;
  if(window.sessionStorage&&window.sessionStorage.getItem(K)==="1")return;
  if(window.sessionStorage)window.sessionStorage.setItem(K,"1");
}catch(e){}
var root=document.createElement("div");
root.id="ms-entry-root";
root.className="ms-entry-overlay";
root.setAttribute("aria-hidden","true");
root.setAttribute("data-testid","mailshield-entry-animation");
var pal=["#ef4444","#ffffff","#dc2626","#f87171"],ps="";
for(var i=0;i<28;i++){
  var a=(i/28)*Math.PI*2+(i%3)*0.14,r=155+(i%4)*54,c=pal[i%4];
  ps+='<span class="ms-entry-particle" style="--ms-x:'+Math.round(Math.cos(a)*r)+'px;--ms-y:'+Math.round(Math.sin(a)*r)+'px;--ms-z:'+(((i%5)-2)*55)+'px;--ms-size:'+(c==="#ffffff"?2.2:2.5+(i%3)*0.7)+'px;--ms-color:'+c+';--ms-delay:'+((i%6)*52)+'ms;--ms-dur:'+(980+(i%4)*85)+'ms"></span>';
}
var tr=[
  ["M 150 64 L 150 32 L 172 16",172,16,0],["M 218 96 L 252 72 L 274 72",274,72,1],
  ["M 224 156 L 266 156 L 284 174",284,174,0],["M 204 216 L 236 246 L 258 246",258,246,1],
  ["M 150 236 L 150 268 L 128 284",128,284,0],["M 96 216 L 64 246 L 42 246",42,246,1],
  ["M 76 156 L 34 156 L 16 138",16,138,0],["M 82 96 L 48 72 L 26 72",26,72,1]
],ns="";
for(var j=0;j<tr.length;j++){
  var t=tr[j],d=t[3]?" ms-entry-net-line--delayed":"",nd=t[3]?" ms-entry-net-node--delayed":"";
  ns+='<g><path d="'+t[0]+'" pathLength="100" class="ms-entry-net-line'+d+'"/><circle cx="'+t[1]+'" cy="'+t[2]+'" r="2.5" class="ms-entry-net-node'+nd+'"/></g>';
}
root.innerHTML='<div class="ms-entry-grid"></div><div class="ms-entry-grid-3d"></div><div class="ms-entry-ambient-glow"></div>'
+'<div class="ms-entry-particles">'+ps+'</div>'
+'<div class="ms-entry-radar-layer"><span class="ms-entry-radar-wave ms-entry-radar-wave--1"></span><span class="ms-entry-radar-wave ms-entry-radar-wave--2"></span><span class="ms-entry-radar-wave ms-entry-radar-wave--3"></span></div>'
+'<div class="ms-entry-stage"><div class="ms-entry-emblem-wrap"><div class="ms-entry-core-glow"></div>'
+'<div class="ms-entry-gyro-stage"><div class="ms-entry-gyro-plane ms-entry-gyro-plane--a"></div><div class="ms-entry-gyro-plane ms-entry-gyro-plane--b"></div></div>'
+'<svg class="ms-entry-network-svg" viewBox="0 0 300 300" fill="none"><defs>'
+'<linearGradient id="msEntryNetGrad" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#ffffff" stop-opacity="0.88"/><stop offset="50%" stop-color="#f87171" stop-opacity="0.8"/><stop offset="100%" stop-color="#dc2626" stop-opacity="0.38"/></linearGradient>'
+'<linearGradient id="msEntryArcGrad" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stop-color="#ef4444" stop-opacity="0"/><stop offset="55%" stop-color="#ef4444" stop-opacity="0.9"/><stop offset="100%" stop-color="#ffffff" stop-opacity="1"/></linearGradient>'
+'</defs>'+ns+'<circle cx="150" cy="150" r="96" class="ms-entry-orbit-track"/><circle cx="150" cy="150" r="96" class="ms-entry-orbit-arc"/></svg>'
+'<div class="ms-entry-shield-3d"><svg class="ms-entry-shield-svg" viewBox="0 0 120 132" fill="none"><defs>'
+'<linearGradient id="msEntryShieldStrokeGrad" x1="15%" y1="0%" x2="85%" y2="100%"><stop offset="0%" stop-color="#ffffff"/><stop offset="35%" stop-color="#fca5a5"/><stop offset="70%" stop-color="#ef4444"/><stop offset="100%" stop-color="#b91c1c"/></linearGradient>'
+'<linearGradient id="msEntryShieldFillGrad" x1="50%" y1="0%" x2="50%" y2="100%"><stop offset="0%" stop-color="#7f1d1d" stop-opacity="0.46"/><stop offset="100%" stop-color="#14070a" stop-opacity="0.78"/></linearGradient>'
+'<linearGradient id="msEntryBeamGrad" x1="0%" y1="0%" x2="0%" y2="100%"><stop offset="0%" stop-color="#ef4444" stop-opacity="0"/><stop offset="65%" stop-color="#ef4444" stop-opacity="0.34"/><stop offset="94%" stop-color="#fecaca" stop-opacity="0.95"/><stop offset="100%" stop-color="#ffffff" stop-opacity="1"/></linearGradient>'
+'<linearGradient id="msEntrySheenGrad" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#ffffff" stop-opacity="0"/><stop offset="50%" stop-color="#ffffff" stop-opacity="0.28"/><stop offset="100%" stop-color="#ffffff" stop-opacity="0"/></linearGradient>'
+'<clipPath id="msEntryShieldClip"><path d="M60 12 L104 28 V63 C104 92 84 112 60 121 C36 112 16 92 16 63 V28 Z"/></clipPath>'
+'</defs>'
+'<path d="M60 10 L106 27 V63 C106 94 85 115 60 124 C35 115 14 94 14 63 V27 Z" class="ms-entry-shield-fill"/>'
+'<path d="M60 10 L106 27 V63 C106 94 85 115 60 124 C35 115 14 94 14 63 V27 Z" pathLength="100" class="ms-entry-shield-outer"/>'
+'<path d="M60 18 L98 32 V62 C98 88 80 106 60 114 C40 106 22 88 22 62 V32 Z" pathLength="100" class="ms-entry-shield-inner"/>'
+'<rect x="36" y="47" width="48" height="33" rx="3.5" class="ms-entry-envelope-fill"/>'
+'<rect x="36" y="47" width="48" height="33" rx="3.5" pathLength="100" class="ms-entry-envelope-box"/>'
+'<path d="M37.5 49.5 L60 66.5 L82.5 49.5" pathLength="100" class="ms-entry-envelope-flap"/>'
+'<g clip-path="url(#msEntryShieldClip)"><rect x="14" y="34" width="92" height="24" fill="url(#msEntryBeamGrad)" class="ms-entry-scan-beam"/><polygon points="32,0 60,0 28,132 0,132" fill="url(#msEntrySheenGrad)" class="ms-entry-sheen"/></g>'
+'</svg></div></div>'
+'<div class="ms-entry-brand"><div class="ms-entry-title"><span class="ms-entry-title-mail">Mail</span><span class="ms-entry-title-shield">Shield</span></div><div class="ms-entry-divider"></div><div class="ms-entry-tagline">Detect. Investigate. Protect.</div></div></div>';
document.body.insertBefore(root,document.body.firstChild);
var mq=window.matchMedia?window.matchMedia("(prefers-reduced-motion: reduce)"):null;
var t1=setTimeout(function(){root.className="ms-entry-overlay ms-entry-overlay--releasing";},4200);
var t2=setTimeout(cleanup,5000);
function onMq(e){if(e.matches)cleanup();}
function cleanup(){
  clearTimeout(t1);clearTimeout(t2);
  if(mq&&mq.removeEventListener)mq.removeEventListener("change",onMq);
  if(root.parentNode)root.parentNode.removeChild(root);
  var st=document.getElementById("ms-entry-style");
  if(st&&st.parentNode)st.parentNode.removeChild(st);
}
if(mq&&mq.addEventListener)mq.addEventListener("change",onMq);
})();</script>"""


def _page(title: str, body: str, extra_head: str = "", extra_body_start: str = "") -> HTMLResponse:
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{APP} — AI-powered email threat detection, geolocation and forensic intelligence platform.">
<meta name="application-name" content="{APP}">{extra_head}
<link rel="icon" type="image/svg+xml" href="/shield.svg"><style>{CSS}</style></head><body>{extra_body_start}
<header><div class="wrap nav"><a class="brand" href="/">{APP}<span>.</span></a>
<a href="/#features">Features</a><a href="/privacy-policy">Privacy Policy</a><a href="/terms">Terms of Service</a>
<a class="btn" href="/login">Sign in</a></div></header>
<main class="wrap">{body}</main>
<footer><div class="wrap nav"><span class="muted">© {date.today().year} {APP} · Smart India Hackathon 2026 · PS 26106</span>
<a href="/privacy-policy">Privacy Policy</a><a href="/terms">Terms of Service</a><a href="mailto:{CONTACT}">Contact</a></div></footer>
</body></html>"""
    return HTMLResponse(doc, headers={"Cache-Control": "public, max-age=300"})


@router.api_route("/", methods=["GET", "HEAD"])
def home():
    token = os.getenv("GOOGLE_SITE_VERIFICATION", "").strip()
    meta = f'\n<meta name="google-site-verification" content="{html.escape(token)}">' if token else ""
    body = f"""
<h1>{APP} — AI-powered email threat detection &amp; forensic intelligence</h1>
<p class="lead">{APP} protects people and organisations from phishing, spoofed senders, business-email-compromise (BEC)
fraud and malicious attachments. It analyses an email, explains why it is dangerous, traces where it really came from and
produces an evidence-grade forensic report.</p>
<p><a class="btn" href="/login">Sign in / Create free account</a> &nbsp; <a class="btn o" href="/privacy-policy">Read our Privacy Policy</a></p>

<h2 id="features">What {APP} does</h2>
<div class="grid">
<div class="card"><h3>Detect threats</h3><p>AI/ML and NLP models plus forensic rules classify each email as safe, suspicious or malicious — phishing, impersonation, BEC and credential-harvesting.</p></div>
<div class="card"><h3>Trace the origin</h3><p>Checks SPF, DKIM and DMARC, rebuilds the mail-server relay path and maps the sending IP's approximate location.</p></div>
<div class="card"><h3>Analyse attachments safely</h3><p>Suspicious attachments and links are inspected in an isolated sandbox — they are never opened on the main server.</p></div>
<div class="card"><h3>Explain &amp; report</h3><p>Every verdict lists exactly what went wrong and is saved as a tamper-evident forensic report for investigators.</p></div>
</div>

<h2>How {APP} uses your Gmail account (optional)</h2>
<p>Connecting Gmail is optional — you can also upload an <code>.eml</code> file or paste an email instead. If you choose to connect,
{APP} uses Google Sign-In (OAuth) and asks for these permissions:</p>
<table><tr><th>Permission</th><th>Why {APP} needs it</th></tr>
<tr><td>Read your email messages (gmail.readonly)</td><td>To scan new messages in your inbox for phishing and fraud and show you the analysis.</td></tr>
<tr><td>Modify labels (gmail.modify)</td><td>Only when <b>you</b> press “Quarantine”: moves that one message to a “Quarantine” (or Spam) label, and back to the inbox if you release it. {APP} never deletes or sends email.</td></tr>
<tr><td>Email address &amp; basic profile</td><td>To identify your account and keep your data separate from other users.</td></tr></table>
<p class="note">{APP}'s use and transfer of information received from Google APIs adheres to the
<a href="https://developers.google.com/terms/api-services-user-data-policy">Google API Services User Data Policy</a>,
including the Limited Use requirements. Google user data is never sold, never used for advertising and never used to train AI models.
Full details are in our <a href="/privacy-policy">Privacy Policy</a>.</p>

<h2>Who it is for</h2>
<p>Individuals, colleges, companies, government departments and cyber-crime investigators who need to detect email fraud early
and investigate where it came from. {APP} was built for Smart India Hackathon 2026 (Problem Statement 26106, AICTE Cyber Security Cell).</p>
"""
    return _page(f"{APP} — AI-powered email threat detection", body, f"{meta}{_ENTRY_HEAD_STYLE}", _ENTRY_BODY_SCRIPT)


@router.api_route("/privacy-policy", methods=["GET", "HEAD"])
def privacy():
    body = f"""
<h1>{APP} Privacy Policy</h1><p class="muted">Last updated: {UPDATED}</p>
<p>This policy explains what information {APP} (“we”, “the app”) collects, how it is used, stored, shared and deleted, and the
choices you have. It applies to the website at https://mailshield-sih.onrender.com and all {APP} features.</p>

<h2>1. Information we collect</h2>
<ul>
<li><b>Account information:</b> your name, email address and a securely hashed password (Argon2) when you register.</li>
<li><b>Emails you submit:</b> <code>.eml</code> files you upload or text you paste for analysis.</li>
<li><b>Google user data (only if you connect Gmail):</b> email messages in your Gmail inbox (headers, body, attachments and labels)
read through the Gmail API, and your Google account email address and basic profile.</li>
<li><b>Analysis results:</b> threat scores, indicators, forensic findings and reports generated from those emails.</li>
<li><b>Technical logs:</b> audit logs of actions (for example “email quarantined”) and standard server logs. We do not use advertising or tracking cookies.</li>
</ul>

<h2>2. How we use Google user data</h2>
<p>We request the following Google OAuth scopes and use them only for the purposes below:</p>
<table><tr><th>Scope</th><th>Data accessed</th><th>Purpose</th></tr>
<tr><td>https://www.googleapis.com/auth/gmail.readonly</td><td>Your email messages and metadata</td><td>Scan incoming messages for phishing, spoofing, fraud and malware and display the results to you.</td></tr>
<tr><td>https://www.googleapis.com/auth/gmail.modify</td><td>Labels of a specific message</td><td>Move a message to a “Quarantine” (or Spam) label and back <b>only when you choose to</b>. We never delete, send or forward email.</td></tr>
<tr><td>userinfo.email, userinfo.profile</td><td>Email address, name</td><td>Sign you in and link the connected mailbox to your {APP} account.</td></tr></table>
<p>We use Google user data <b>only</b> to provide and improve the user-facing email-security features of {APP} that you see in the app.
We do <b>not</b>:</p>
<ul><li>sell Google user data or transfer it to data brokers or advertisers;</li>
<li>use it for advertising, retargeting or personalised ads;</li>
<li>use it to develop, improve or train generalised or non-personalised AI/ML models;</li>
<li>allow humans to read your email, except (a) with your explicit consent, (b) where necessary for security purposes such as investigating abuse,
(c) to comply with applicable law, or (d) when data is aggregated and anonymised for internal operations.</li></ul>
<p class="note"><b>Limited Use disclosure:</b> {APP}'s use and transfer to any other app of information received from Google APIs will adhere to the
<a href="https://developers.google.com/terms/api-services-user-data-policy">Google API Services User Data Policy</a>, including the Limited Use requirements.</p>

<h2>3. How emails are analysed</h2>
<ul>
<li>Emails are analysed by our own detection engine (rules, machine-learning and NLP models) on our server.</li>
<li>Suspicious attachments and links are sent to {APP}'s own isolated sandbox service for static analysis. The sandbox receives only the
attachment files, links and message body — never your password, Google tokens or account details — and keeps nothing after analysis.</li>
<li>If the AI-explanation or assistant features are enabled, short excerpts of the analysed email may be sent to Google's Gemini API
solely to generate the explanation you requested. These excerpts are not used by us for any other purpose.</li>
<li>To trace where an email came from, sender IP addresses and domain names (not email content) may be looked up with public IP-geolocation,
DNS and threat-reputation services.</li></ul>

<h2>4. Sharing</h2>
<p>We do not share your personal data or Google user data with third parties, except the processors listed in section 3 needed to provide the
feature you used, our hosting provider (Render) which stores the data on our behalf, or when required by law. Reports you choose to download or
share are under your control.</p>

<h2>5. Storage, security and retention</h2>
<ul>
<li>Data is stored in a PostgreSQL database hosted on Render. Connections use HTTPS/TLS.</li>
<li>Google OAuth tokens are encrypted at rest (Fernet/AES) and are used only by the server; they are never shown in the browser.</li>
<li>Each user can see only their own data (per-user isolation). Forensic reports are protected by a SHA-256 hash chain that stores only hashes, not email content.</li>
<li>Analysed emails and reports are automatically deleted after <b>90 days</b> (configurable), or earlier when you delete them.</li></ul>

<h2>6. Your choices and rights</h2>
<ul>
<li><b>Delete your data:</b> in the app open <i>Privacy &amp; Compliance</i> and use the delete-my-data option to erase all your analyses, reports and stored Gmail tokens, or delete individual cases.</li>
<li><b>Disconnect Gmail:</b> disconnect in the app, or revoke access at any time at <a href="https://myaccount.google.com/permissions">myaccount.google.com/permissions</a>.</li>
<li><b>Access or correction:</b> email us at <a href="mailto:{CONTACT}">{CONTACT}</a>. We respond within 30 days.</li>
<li>We process personal data in line with India's Digital Personal Data Protection Act, 2023.</li></ul>

<h2>7. Children</h2><p>{APP} is not directed at children under 18 and we do not knowingly collect their data.</p>
<h2>8. Changes</h2><p>We will post any change to this policy on this page and update the “Last updated” date.</p>
<h2>9. Contact</h2><p>{APP} — Team Raven Forge · Email: <a href="mailto:{CONTACT}">{CONTACT}</a></p>
"""
    return _page(f"Privacy Policy — {APP}", body)


@router.api_route("/terms", methods=["GET", "HEAD"])
def terms():
    body = f"""
<h1>{APP} Terms of Service</h1><p class="muted">Last updated: {UPDATED}</p>
<p>By creating an account or using {APP} you agree to these terms.</p>
<h2>1. The service</h2><p>{APP} is an email-security and forensic-analysis tool built for Smart India Hackathon 2026. It is provided free of charge,
“as is”, as a prototype, without warranties of any kind. Threat verdicts are decision support, not a guarantee; always use your own judgement.</p>
<h2>2. Your account</h2><p>Keep your password confidential. You are responsible for activity under your account. Only connect mailboxes you own or are authorised to analyse.</p>
<h2>3. Acceptable use</h2><p>Do not use {APP} to break the law, to access other people's email without permission, to attack or overload the service, or to upload material you have no right to share.
Reports produced by {APP} may be used for your security, incident-response and legal purposes.</p>
<h2>4. Google data</h2><p>Use of Gmail data is governed by our <a href="/privacy-policy">Privacy Policy</a> and the Google API Services User Data Policy, including the Limited Use requirements.</p>
<h2>5. Liability</h2><p>To the extent permitted by law, the {APP} team is not liable for losses arising from use of the prototype, including missed or incorrect detections.</p>
<h2>6. Termination</h2><p>You may stop using {APP} and delete your data at any time. We may suspend accounts that misuse the service.</p>
<h2>7. Governing law</h2><p>These terms are governed by the laws of India.</p>
<h2>8. Contact</h2><p><a href="mailto:{CONTACT}">{CONTACT}</a></p>
"""
    return _page(f"Terms of Service — {APP}", body)
