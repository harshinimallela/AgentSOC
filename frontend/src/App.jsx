import React, { useState, useRef, useEffect, useCallback } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer,
  RadarChart, Radar, PolarGrid, PolarAngleAxis, PolarRadiusAxis,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from "recharts";
import {
  Shield, AlertTriangle, CheckCircle, Clock, Play, Square,
  Download, FileText, Terminal, Network, Target, Zap, Lock,
  ChevronRight, Activity, Sun, Moon, BookOpen, Layers,
  AlertCircle, Search, Eye, Database, Globe,
} from "lucide-react";
import "./App.css";

const API = import.meta.env.VITE_API_URL || "http://localhost:3001";

// ── Theme ─────────────────────────────────────────────────────────────────────
const DARK = {
  bg:      "#0f172a",
  surface: "#1e293b",
  card:    "#1e293b",
  border:  "rgba(255,255,255,0.08)",
  text:    "#f1f5f9",
  muted:   "#64748b",
  green:   "#22c55e",
  red:     "#ef4444",
  orange:  "#f97316",
  yellow:  "#eab308",
  blue:    "#38bdf8",
  purple:  "#a78bfa",
  glass:   "rgba(30,41,59,0.7)",
};
const LIGHT = {
  bg:      "#f8fafc",
  surface: "#ffffff",
  card:    "#ffffff",
  border:  "rgba(0,0,0,0.08)",
  text:    "#0f172a",
  muted:   "#64748b",
  green:   "#16a34a",
  red:     "#dc2626",
  orange:  "#ea580c",
  yellow:  "#ca8a04",
  blue:    "#0284c7",
  purple:  "#7c3aed",
  glass:   "rgba(255,255,255,0.85)",
};

const SEV_COLOR = (t, sev) => {
  const s = (sev||"low").toLowerCase();
  return s==="critical"?t.red : s==="high"?t.orange : s==="medium"?t.yellow : t.green;
};

// ── Animations ────────────────────────────────────────────────────────────────
const fadeUp   = { hidden:{opacity:0,y:20}, show:{opacity:1,y:0,transition:{duration:0.4}} };
const stagger  = { show:{transition:{staggerChildren:0.08}} };
const scaleIn  = { hidden:{opacity:0,scale:0.93}, show:{opacity:1,scale:1,transition:{duration:0.35}} };

// ── Helpers ───────────────────────────────────────────────────────────────────
function sev(s){ return (s||"low").toLowerCase(); }

function GlassCard({children, t, className="", style={}}){
  return (
    <div className={`glass-card ${className}`}
      style={{background:t.glass,border:`1px solid ${t.border}`,borderRadius:16,
              backdropFilter:"blur(12px)",WebkitBackdropFilter:"blur(12px)",
              boxShadow:`0 4px 24px rgba(0,0,0,${t===DARK?0.3:0.08})`,
              padding:20,...style}}>
      {children}
    </div>
  );
}

function SectionTitle({icon:Icon, label, color, t}){
  return (
    <div style={{display:"flex",alignItems:"center",gap:8,marginBottom:16}}>
      <div style={{background:`${color}20`,borderRadius:8,padding:6,display:"flex"}}>
        <Icon size={15} style={{color}} />
      </div>
      <span style={{fontSize:11,fontWeight:700,textTransform:"uppercase",letterSpacing:"0.1em",color:t.muted}}>
        {label}
      </span>
    </div>
  );
}

function Badge({sev:s, label, t}){
  const color = SEV_COLOR(t,s);
  return (
    <span style={{background:`${color}20`,color,border:`1px solid ${color}40`,
                  padding:"2px 9px",borderRadius:12,fontSize:9,fontWeight:700,
                  textTransform:"uppercase",letterSpacing:"0.08em",whiteSpace:"nowrap"}}>
      {label||s}
    </span>
  );
}

function ThemeToggle({dark,onToggle}){
  return (
    <motion.button onClick={onToggle} whileTap={{scale:0.9}} whileHover={{scale:1.05}}
      style={{background:dark?"#1d4ed8":"#e2e8f0",border:`1px solid ${dark?"#3b82f6":"#cbd5e1"}`,
              borderRadius:999,width:54,height:28,cursor:"pointer",position:"relative",
              display:"flex",alignItems:"center",padding:3}}>
      <motion.div style={{background:dark?"#fff":"#1e293b",borderRadius:"50%",
                          width:20,height:20,display:"flex",alignItems:"center",justifyContent:"center"}}
        animate={{x:dark?28:0}} transition={{type:"spring",stiffness:500,damping:30}}>
        {dark ? <Moon size={11} color="#1d4ed8"/> : <Sun size={11} color="#f8fafc"/>}
      </motion.div>
    </motion.button>
  );
}

// ── Score Gauge ───────────────────────────────────────────────────────────────
function ScoreGauge({score, t}){
  const s     = Math.min(100,Math.max(0,score||0));
  const sev_  = s>75?"critical":s>50?"high":s>25?"medium":"low";
  const color = SEV_COLOR(t,sev_);
  const R=50, C=2*Math.PI*R;
  return (
    <div style={{display:"flex",flexDirection:"column",alignItems:"center"}}>
      <svg width="120" height="120" viewBox="0 0 120 120">
        <circle cx="60" cy="60" r={R} fill="none" stroke={`${color}18`} strokeWidth="10"/>
        <motion.circle cx="60" cy="60" r={R} fill="none" stroke={color} strokeWidth="10"
          strokeLinecap="round" transform="rotate(-90 60 60)"
          initial={{strokeDasharray:`0 ${C}`}}
          animate={{strokeDasharray:`${(s/100)*C} ${C}`}}
          transition={{duration:1.4,ease:"easeOut"}}/>
        <text x="60" y="56" textAnchor="middle" fill={color} fontSize="26" fontWeight="700"
              fontFamily="'Space Mono',monospace">{s}</text>
        <text x="60" y="72" textAnchor="middle" fill={t.muted} fontSize="10">/100</text>
      </svg>
      <Badge sev={sev_} label={`${sev_} risk`} t={t}/>
    </div>
  );
}

// ── Agent Pipeline ────────────────────────────────────────────────────────────
const AGENTS = [
  {id:"triage",    label:"Triage",      icon:Search,    color:"#a78bfa"},
  {id:"red",       label:"Red Team",    icon:Target,    color:"#ef4444"},
  {id:"blue",      label:"Blue Team",   icon:Shield,    color:"#38bdf8"},
  {id:"containment",label:"Contain",   icon:Lock,      color:"#f97316"},
  {id:"reporting", label:"Report",      icon:FileText,  color:"#22c55e"},
];

function AgentPipeline({agentStatus, t}){
  return (
    <div style={{display:"flex",alignItems:"center",gap:0,overflowX:"auto"}}>
      {AGENTS.map((ag,i) => {
        const st = agentStatus[ag.id];
        const done   = st==="done";
        const active = st==="running"||st==="thinking";
        const err    = st==="error";
        const color  = err?t.red:done?ag.color:active?ag.color:`${t.muted}50`;
        return (
          <React.Fragment key={ag.id}>
            <motion.div animate={{scale:active?[1,1.08,1]:1}}
              transition={{repeat:active?Infinity:0,duration:1.2}}
              style={{display:"flex",flexDirection:"column",alignItems:"center",minWidth:70}}>
              <div style={{width:36,height:36,borderRadius:"50%",display:"flex",alignItems:"center",
                            justifyContent:"center",marginBottom:5,transition:"all 0.3s",
                            background:done||active?`${color}20`:`${t.muted}10`,
                            border:`2px solid ${done||active||err?color:`${t.muted}30`}`,
                            boxShadow:active||done?`0 0 16px ${color}40`:"none"}}>
                {err ? <AlertCircle size={15} style={{color:t.red}}/> :
                 done ? <CheckCircle size={15} style={{color}}/> :
                 active ? <motion.div animate={{rotate:360}} transition={{repeat:Infinity,duration:1,ease:"linear"}}>
                            <Activity size={15} style={{color}}/>
                          </motion.div> :
                 <ag.icon size={15} style={{color:`${t.muted}60`}}/>}
              </div>
              <span style={{fontSize:9,fontWeight:600,color:done||active?color:t.muted,textAlign:"center"}}>
                {ag.label}
              </span>
            </motion.div>
            {i < AGENTS.length-1 && (
              <div style={{height:2,flex:1,minWidth:12,margin:"0 2px 20px",
                            background:done?`${ag.color}40`:active?`${ag.color}20`:`${t.muted}15`,
                            transition:"all 0.4s"}}/>
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
}

// ── Kill Chain ────────────────────────────────────────────────────────────────
const KC_STAGES = ["Reconnaissance","Resource Development","Initial Access",
                   "Execution","Persistence","Privilege Escalation",
                   "Defense Evasion","Lateral Movement","Impact"];

function KillChain({stages=[],story, t}){
  const active = new Set(stages.map(s=>s.toLowerCase()));
  return (
    <div>
      {story && <p style={{fontSize:11,color:t.muted,fontStyle:"italic",marginBottom:12,lineHeight:1.6}}>"{story}"</p>}
      <div style={{display:"flex",alignItems:"center",flexWrap:"wrap",gap:0}}>
        {KC_STAGES.map((st,i) => {
          const on = active.has(st.toLowerCase());
          return (
            <React.Fragment key={st}>
              <motion.div initial={{opacity:0,y:6}} animate={{opacity:1,y:0}} transition={{delay:i*0.05}}
                style={{display:"flex",flexDirection:"column",alignItems:"center",minWidth:66}}>
                <div style={{width:30,height:30,borderRadius:"50%",display:"flex",alignItems:"center",
                              justifyContent:"center",marginBottom:4,fontSize:on?11:10,fontWeight:700,
                              background:on?`${t.purple}20`:`${t.muted}10`,
                              border:`2px solid ${on?t.purple:`${t.muted}20`}`,
                              color:on?t.purple:t.muted,
                              boxShadow:on?`0 0 12px ${t.purple}40`:"none"}}>
                  {on?<AlertTriangle size={13}/>:i+1}
                </div>
                <span style={{fontSize:8,textAlign:"center",color:on?t.purple:t.muted,
                              lineHeight:1.2,maxWidth:60}}>{st.split(" ").join("\n")}</span>
              </motion.div>
              {i < KC_STAGES.length-1 && (
                <div style={{height:2,flex:1,minWidth:6,background:on&&active.has(KC_STAGES[i+1]?.toLowerCase())?t.purple:`${t.muted}15`}}/>
              )}
            </React.Fragment>
          );
        })}
      </div>
    </div>
  );
}

// ── MITRE Matrix ──────────────────────────────────────────────────────────────
const TACTICS = [
  {id:"TA0043",name:"Reconnaissance",abbr:"Recon"},
  {id:"TA0042",name:"Resource Development",abbr:"Res Dev"},
  {id:"TA0001",name:"Initial Access",abbr:"Init Acc"},
  {id:"TA0002",name:"Execution",abbr:"Exec"},
  {id:"TA0003",name:"Persistence",abbr:"Persist"},
  {id:"TA0004",name:"Privilege Escalation",abbr:"Priv Esc"},
  {id:"TA0005",name:"Defense Evasion",abbr:"Def Eva"},
  {id:"TA0006",name:"Credential Access",abbr:"Cred Acc"},
  {id:"TA0007",name:"Discovery",abbr:"Discov"},
  {id:"TA0008",name:"Lateral Movement",abbr:"Lat Mov"},
  {id:"TA0009",name:"Collection",abbr:"Collect"},
  {id:"TA0011",name:"Command & Control",abbr:"C2"},
  {id:"TA0010",name:"Exfiltration",abbr:"Exfil"},
  {id:"TA0040",name:"Impact",abbr:"Impact"},
];

function MitreMatrix({threats=[], t, llmFailed=false}){
  const hits = {};
  threats.forEach(th => {
    const tname = (th.tactic||"").toLowerCase().trim();
    const tid   = (th.tactic_id||"").toUpperCase().trim();
    TACTICS.forEach(tac => {
      // Match by ID, full name, abbreviation, or partial name
      const matched = tac.id===tid
        || tac.name.toLowerCase()===tname
        || tac.abbr.toLowerCase()===tname
        || tname.includes(tac.name.toLowerCase().split(" ")[0])
        || tac.name.toLowerCase().includes(tname.split(" ")[0]);
      if (matched && tname.length>2) {
        if (!hits[tac.id]) hits[tac.id]=[];
        hits[tac.id].push(th);
      }
    });
  });

  return (
    <div>
      <div style={{display:"grid",gridTemplateColumns:"repeat(7,1fr)",gap:5,marginBottom:12}}>
        {TACTICS.map((tac,i) => {
          const h    = hits[tac.id]||[];
          const on   = h.length>0;
          const topS = h.reduce((b,x)=>["critical","high","medium","low"].indexOf(x.severity)<["critical","high","medium","low"].indexOf(b)?x.severity:b,"low");
          const c    = on?SEV_COLOR(t,topS):`${t.muted}30`;
          return (
            <motion.div key={tac.id} initial={{opacity:0,y:4}} animate={{opacity:1,y:0}} transition={{delay:i*0.03}}
              title={on?h.map(x=>`${x.technique_id} ${x.technique}`).join("\n"):tac.name}
              style={{borderRadius:7,padding:"6px 4px",textAlign:"center",cursor:"default",position:"relative",
                      background:on?`${c}18`:`${t.muted}08`,border:`1.5px solid ${on?c:`${t.muted}15`}`,
                      boxShadow:on?`0 0 8px ${c}25`:"none"}}>
              {on && (
                <motion.div animate={{scale:[1,1.25,1]}} transition={{repeat:Infinity,duration:2}}
                  style={{position:"absolute",top:-4,right:-4,width:13,height:13,borderRadius:"50%",
                          background:c,display:"flex",alignItems:"center",justifyContent:"center",fontSize:7,
                          color:"#fff",fontWeight:700,boxShadow:`0 0 8px ${c}`}}>
                  {h.length}
                </motion.div>
              )}
              <div style={{fontSize:8.5,fontWeight:700,color:on?c:t.muted}}>{tac.abbr}</div>
            </motion.div>
          );
        })}
      </div>
      {threats.length>0 && (
        <div style={{display:"flex",flexDirection:"column",gap:5}}>
          {threats.slice(0,5).map((th,i) => (
            <motion.div key={i} initial={{opacity:0,x:-8}} animate={{opacity:1,x:0}} transition={{delay:i*0.07}}
              style={{display:"flex",alignItems:"flex-start",gap:8,padding:"8px 10px",borderRadius:8,
                      background:`${SEV_COLOR(t,th.severity)}12`,border:`1px solid ${SEV_COLOR(t,th.severity)}25`}}>
              <span style={{fontFamily:"'Space Mono',monospace",fontSize:10,fontWeight:700,color:SEV_COLOR(t,th.severity),minWidth:52,flexShrink:0}}>
                {th.technique_id}
              </span>
              <span style={{fontSize:10,color:t.text,flex:1,lineHeight:1.4}}>{th.technique}</span>
              <Badge sev={th.severity} t={t}/>
            </motion.div>
          ))}
        </div>
      )}
    </div>
  );
}

// ── CVE List ──────────────────────────────────────────────────────────────────
function CVEList({vulns=[], t}){
  if (!vulns.length) return <p style={{fontSize:11,color:t.muted}}>No CVEs detected.</p>;
  return (
    <motion.div variants={stagger} initial="hidden" animate="show" style={{display:"flex",flexDirection:"column",gap:8}}>
      {vulns.map((v,i) => (
        <motion.div key={i} variants={fadeUp}
          style={{padding:"10px 12px",borderRadius:10,
                  background:`${SEV_COLOR(t,v.severity)}10`,
                  border:`1px solid ${SEV_COLOR(t,v.severity)}30`}}>
          <div style={{display:"flex",justifyContent:"space-between",alignItems:"flex-start",gap:8,marginBottom:4}}>
            <span style={{fontFamily:"'Space Mono',monospace",fontSize:11,fontWeight:700,color:SEV_COLOR(t,v.severity)}}>
              {v.cve||v.type||"Unknown"}
            </span>
            <div style={{display:"flex",gap:6,alignItems:"center",flexShrink:0}}>
              {v.cvss && <span style={{fontSize:10,color:t.muted}}>CVSS {v.cvss}</span>}
              <Badge sev={v.severity} t={t}/>
            </div>
          </div>
          <p style={{fontSize:10,color:t.muted,lineHeight:1.5}}>{v.description}</p>
          {v.technology && <p style={{fontSize:9,color:`${t.muted}80`,marginTop:3}}>Affects: {v.technology}</p>}
        </motion.div>
      ))}
    </motion.div>
  );
}

// ── Live Feed Item ────────────────────────────────────────────────────────────
const AGENT_COLORS = {red:"#ef4444",blue:"#38bdf8",triage:"#a78bfa",containment:"#f97316",reporting:"#22c55e",orchestrator:"#6366f1",system:"#64748b"};

function FeedItem({evt, t}){
  const [expanded, setExpanded] = React.useState(false);
  const ac  = AGENT_COLORS[evt.agent]||"#64748b";
  const sc  = SEV_COLOR(t, evt.severity||evt.status);
  const isErr = evt.status==="error";
  const content = evt.content || "";
  const isLong  = content.length > 120;

  return (
    <motion.div variants={fadeUp}
      style={{display:"flex",gap:10,padding:"9px 0",borderBottom:`1px solid ${t.border}`}}>
      <div style={{width:4,borderRadius:3,background:sc,flexShrink:0,minHeight:18}}/>
      <div style={{flex:1,minWidth:0}}>
        <div style={{display:"flex",alignItems:"center",gap:7,marginBottom:4,flexWrap:"wrap"}}>
          <span style={{fontSize:9,fontWeight:700,textTransform:"uppercase",letterSpacing:"0.1em",
                        padding:"2px 8px",borderRadius:99,background:`${ac}20`,color:ac,border:`1px solid ${ac}30`}}>
            {evt.agent}
          </span>
          <span style={{fontSize:9,color:t.muted,fontFamily:"monospace",background:`${t.muted}12`,
                        padding:"1px 6px",borderRadius:5}}>{evt.step}</span>
          {isErr && <span style={{fontSize:9,color:t.red,fontWeight:700}}>ERROR</span>}
          <span style={{fontSize:9,color:`${t.muted}50`,marginLeft:"auto",flexShrink:0}}>
            {evt.timestamp?new Date(evt.timestamp).toLocaleTimeString():""}
          </span>
        </div>
        <p style={{fontSize:11,color:isErr?t.red:t.text,lineHeight:1.5,
                   fontFamily:isErr?"monospace":"inherit",
                   background:isErr?`${t.red}08`:undefined,
                   padding:isErr?"6px 8px":undefined,
                   borderRadius:isErr?6:undefined,
                   border:isErr?`1px solid ${t.red}20`:undefined,
                   wordBreak:"break-word",
                   display:"-webkit-box",WebkitLineClamp:expanded?undefined:3,
                   WebkitBoxOrient:"vertical",overflow:expanded?"visible":"hidden"}}>
          {/* For errors, show short summary not raw JSON */}
          {isErr ? (content.includes("401") ? "❌ Invalid API key — update LLM_PROVIDER and API key in .env file" :
                    content.includes("429") ? "⏳ Rate limit reached — wait 60s or switch provider" :
                    content.includes("timeout") ? "⏱ Request timeout — model too slow, try groq provider" :
                    content.slice(0, 200)) : content}
        </p>
        {isLong && !isErr && (
          <button onClick={()=>setExpanded(e=>!e)}
            style={{fontSize:9,color:ac,background:"none",border:"none",cursor:"pointer",
                    padding:0,marginTop:3,fontFamily:"inherit"}}>
            {expanded?"▲ show less":"▼ show more"}
          </button>
        )}
      </div>
    </motion.div>
  );
}

// ── Export helpers ────────────────────────────────────────────────────────────
function dl(blob, name){ const u=URL.createObjectURL(blob); Object.assign(document.createElement("a"),{href:u,download:name}).click(); URL.revokeObjectURL(u); }

function exportJSON(data, target, scanId){ dl(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}), `AgentSOC-${target}-${scanId}.json`); }

function exportHTML(report, red, target){
  const meta = report?.report_metadata||{};
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"/><title>AgentSOC IR — ${target}</title>
<style>*{box-sizing:border-box}body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;padding:40px;line-height:1.6;margin:0}
h1{color:#38bdf8;font-size:1.8rem;margin-bottom:4px}h2{color:#94a3b8;font-size:1rem;text-transform:uppercase;letter-spacing:.1em;margin:28px 0 10px;border-bottom:1px solid #1e293b;padding-bottom:6px}
.badge{display:inline-block;padding:2px 10px;border-radius:12px;font-size:.75rem;font-weight:700;text-transform:uppercase}
.critical{background:#7f1d1d;color:#fca5a5;border:1px solid #dc2626}.high{background:#7c2d12;color:#fdba74;border:1px solid #ea580c}
.medium{background:#713f12;color:#fde047;border:1px solid #ca8a04}.low{background:#14532d;color:#86efac;border:1px solid #16a34a}
.metrics{display:flex;gap:20px;flex-wrap:wrap;margin:20px 0}.metric{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:16px 24px}
.metric-val{font-size:2rem;font-weight:700;color:#38bdf8}.metric-lbl{font-size:.75rem;color:#64748b;text-transform:uppercase;margin-top:4px}
.card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:20px;margin-bottom:16px}
.vuln{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:12px;margin-bottom:8px}
.action{display:flex;gap:12px;padding:10px 0;border-bottom:1px solid #1e293b}.action:last-child{border:none}
p{margin:0 0 8px;color:#94a3b8}strong{color:#e2e8f0}
</style></head><body>
<h1>🛡 AgentSOC — Security Incident Report</h1>
<p><strong>${target}</strong> &nbsp;·&nbsp; ${meta.report_id||"N/A"} &nbsp;·&nbsp; ${meta.date||new Date().toLocaleDateString()} &nbsp;·&nbsp; ${meta.classification||"CONFIDENTIAL"}</p>
<div style="margin-top:10px"><span class="badge ${(report?.incident_severity||"").toLowerCase().includes("p1")?"critical":(report?.incident_severity||"").toLowerCase().includes("p2")?"high":"medium"}">${report?.incident_severity||"UNKNOWN"}</span></div>
<h2>Executive Summary</h2><div class="card"><p style="color:#e2e8f0;font-size:1rem">${report?.executive_summary||"N/A"}</p></div>
<h2>Key Metrics</h2><div class="metrics">
<div class="metric"><div class="metric-val">${red?.attack_surface_score||0}</div><div class="metric-lbl">Attack Surface</div></div>
<div class="metric"><div class="metric-val">${red?.vulnerabilities?.length||0}</div><div class="metric-lbl">CVEs Found</div></div>
<div class="metric"><div class="metric-val">${red?.open_ports?.length||0}</div><div class="metric-lbl">Open Ports</div></div>
<div class="metric"><div class="metric-val">${report?.response_actions?.length||0}</div><div class="metric-lbl">Actions</div></div></div>
<h2>Vulnerabilities</h2>${(red?.vulnerabilities||[]).map(v=>`<div class="vuln"><span style="font-family:monospace;color:#fca5a5;font-weight:700">${v.cve||"?"}</span><span class="badge ${v.severity||"low"}" style="margin-left:10px">${v.severity} CVSS ${v.cvss||"?"}</span><p style="margin-top:6px;font-size:.85rem">${v.description||""}</p></div>`).join("")||"<p>None detected</p>"}
<h2>Response Actions</h2>${(report?.response_actions||[]).map(a=>`<div class="action"><strong style="color:${a.priority==="P1"?"#ef4444":a.priority==="P2"?"#f97316":"#eab308"}">${a.priority}</strong><div><strong>${a.action}</strong><p style="margin:2px 0 0">Owner: ${a.owner||"?"} · Deadline: ${a.deadline||"?"} · ${a.effort_hours||"?"}h</p></div></div>`).join("")||"<p>None generated</p>"}
<h2>Recommendations</h2><ul>${(report?.recommendations||[]).map(r=>`<li style="margin-bottom:8px;color:#94a3b8">${r}</li>`).join("")}</ul>
</body></html>`;
  dl(new Blob([html],{type:"text/html"}), `AgentSOC-IR-${target}.html`);
}

// ── Main App ──────────────────────────────────────────────────────────────────
export default function App(){
  const [dark,setDark] = useState(()=>localStorage.getItem("agentsoc-theme")!=="light");
  const t = dark ? DARK : LIGHT;

  const [target,    setTarget]    = useState("example.com");
  const [loading,   setLoading]   = useState(false);
  const [logs,      setLogs]      = useState([]);
  const [tab,       setTab]       = useState("dashboard");
  const [scanId,    setScanId]    = useState("");

  const [triage,    setTriage]    = useState(null);
  const [redData,   setRedData]   = useState(null);
  const [blueData,  setBlueData]  = useState(null);
  const [contain,   setContain]   = useState(null);
  const [report,    setReport]    = useState(null);
  const [agentSt,   setAgentSt]   = useState({});

  const esRef   = useRef(null);
  const feedRef = useRef(null);

  useEffect(()=>{ localStorage.setItem("agentsoc-theme", dark?"dark":"light"); }, [dark]);
  useEffect(()=>{ if(feedRef.current) feedRef.current.scrollTop=feedRef.current.scrollHeight; }, [logs]);

  const reset = useCallback(()=>{
    setLogs([]); setTriage(null); setRedData(null);
    setBlueData(null); setContain(null); setReport(null);
    setAgentSt({});
  },[]);

  const startScan = useCallback(()=>{
    if(!target.trim()) return;
    esRef.current?.close();
    reset();
    setLoading(true);
    setScanId(`scan-${Date.now().toString(36)}`);
    setTab("feed");

    const es = new EventSource(`${API}/scan?target=${encodeURIComponent(target.trim())}`);
    esRef.current = es;

    es.onmessage = (e)=>{
      let d; try{ d=JSON.parse(e.data); }catch{ return; }
      if(d.status==="done"&&d.agent==="system"){ setLoading(false); es.close(); return; }
      if(d.error){ setLoading(false); es.close(); return; }

      setLogs(prev=>[...prev,d]);

      // Update agent pipeline status
      if(d.agent && d.agent!=="system" && d.agent!=="orchestrator"){
        setAgentSt(prev=>({...prev,[d.agent]:d.status==="done"?"done":d.status==="error"?"error":"running"}));
      }

      // Extract structured payloads
      if(d.result?.target_type) setTriage(d.result);
      if(d.result?.open_ports!==undefined) setRedData(d.result);
      if(d.analysis?.detected_threats!==undefined) setBlueData(d.analysis);
      if(d.plan?.containment_steps!==undefined) setContain(d.plan);
      if(d.report?.report_metadata!==undefined) setReport(d.report);
      if(d.final){ setRedData(d.final.red_findings); setBlueData(d.final.blue_analysis); setContain(d.final.containment_plan); setReport(d.final.incident_report); setTriage(d.final.triage); }
    };
    es.onerror=()=>{ setLoading(false); es.close(); };
  },[target,reset]);

  const stopScan = ()=>{ esRef.current?.close(); setLoading(false); };

  // Stats
  const counts = {critical:0,high:0,medium:0,low:0};
  logs.forEach(l=>{ const s=sev(l.severity); if(s in counts) counts[s]++; });
  const sevPie   = Object.entries(counts).filter(([,v])=>v>0).map(([n,v])=>({name:n,value:v}));
  const PIE_COLS = [DARK.red,DARK.orange,DARK.yellow,DARK.green];
  const agentBar = Object.entries(logs.reduce((a,l)=>{if(l.agent)a[l.agent]=(a[l.agent]||0)+1;return a;},{})).map(([a,c])=>({agent:a,count:c}));
  const threatScore = blueData?.risk_score??redData?.attack_surface_score??0;

  const radarData = (blueData?.detected_threats||[]).slice(0,6).map(d=>({subject:d.tactic||"?",confidence:d.confidence||50}));

  const TABS = ["dashboard","feed","threats","mitre","containment","report"];

  return (
    <div style={{minHeight:"100vh",background:t.bg,color:t.text,fontFamily:"'Space Mono','Fira Code',monospace",transition:"background 0.3s,color 0.3s"}}>
      {/* Ambient background effect */}
      <div style={{position:"fixed",inset:0,pointerEvents:"none",zIndex:0,
                   background:`radial-gradient(ellipse at 20% 50%, ${t.blue}08 0%, transparent 60%), radial-gradient(ellipse at 80% 20%, ${t.purple}06 0%, transparent 50%)`}}/>

      {/* ── HEADER ─────────────────────────────────────────────────────────── */}
      <header style={{position:"sticky",top:0,zIndex:100,background:`${t.glass}`,
                      backdropFilter:"blur(16px)",WebkitBackdropFilter:"blur(16px)",
                      borderBottom:`1px solid ${t.border}`,padding:"10px 24px",
                      display:"flex",alignItems:"center",justifyContent:"space-between"}}>
        <div style={{display:"flex",alignItems:"center",gap:12}}>
          <motion.div animate={{rotate:loading?360:0}} transition={{duration:2.5,repeat:loading?Infinity:0,ease:"linear"}}
            style={{background:"linear-gradient(135deg,#1d4ed8,#7c3aed)",borderRadius:10,padding:7,display:"flex",
                    boxShadow:"0 0 20px rgba(99,102,241,0.4)"}}>
            <Shield size={18} color="#fff"/>
          </motion.div>
          <div>
            <span style={{fontWeight:700,fontSize:15,letterSpacing:"-0.01em"}}>AgentSOC</span>
          </div>
          {loading && (
            <motion.div initial={{opacity:0}} animate={{opacity:1}}
              style={{display:"flex",alignItems:"center",gap:6,fontSize:10,padding:"3px 10px",
                      borderRadius:99,background:`${t.blue}18`,color:t.blue,border:`1px solid ${t.blue}30`}}>
              <motion.span animate={{opacity:[1,0.2,1]}} transition={{repeat:Infinity,duration:1}}>●</motion.span>
              Scanning {target}
            </motion.div>
          )}
        </div>
        <div style={{display:"flex",alignItems:"center",gap:12}}>
          {report && <span style={{fontSize:9,padding:"3px 10px",borderRadius:99,background:`${t.green}18`,color:t.green,border:`1px solid ${t.green}30`}}>✓ Complete</span>}
          <ThemeToggle dark={dark} onToggle={()=>setDark(d=>!d)}/>
        </div>
      </header>

      <main style={{maxWidth:1300,margin:"0 auto",padding:"20px 16px",position:"relative",zIndex:1}}>

        {/* ── API ERROR BANNER (shown when LLM agents failed) ─────────────────── */}
        {logs.some(l=>l.status==="error"&&(l.agent==="blue"||l.agent==="triage"||l.agent==="containment")) && (
          <motion.div initial={{opacity:0,y:-8}} animate={{opacity:1,y:0}} style={{marginBottom:16}}>
            <div style={{padding:"12px 16px",borderRadius:12,background:`${t.red}10`,
                         border:`1px solid ${t.red}30`,display:"flex",alignItems:"flex-start",gap:10}}>
              <AlertCircle size={16} style={{color:t.red,flexShrink:0,marginTop:2}}/>
              <div style={{flex:1}}>
                <p style={{fontSize:11,fontWeight:700,color:t.red,marginBottom:4}}>
                  ⚠ LLM API Error Detected — AI agents failed to connect
                </p>
                <p style={{fontSize:10,color:t.muted,lineHeight:1.5}}>
                  Your API key is invalid or missing. The system is using <strong style={{color:t.text}}>fallback data</strong> where possible.
                  Fix: open <code style={{background:`${t.muted}15`,padding:"1px 5px",borderRadius:4}}>.env</code> and set{" "}
                  <code style={{background:`${t.muted}15`,padding:"1px 5px",borderRadius:4}}>LLM_PROVIDER=groq</code> +{" "}
                  <code style={{background:`${t.muted}15`,padding:"1px 5px",borderRadius:4}}>GROQ_API_KEY=gsk_...</code>
                  {" "}(free at <a href="https://console.groq.com" target="_blank" rel="noreferrer" style={{color:t.blue}}>console.groq.com</a>)
                </p>
              </div>
            </div>
          </motion.div>
        )}

        {/* ── SCAN BAR ───────────────────────────────────────────────────────── */}
        <motion.div initial={{opacity:0,y:-12}} animate={{opacity:1,y:0}} style={{marginBottom:20}}>
          <GlassCard t={t}>
            {/* Agent pipeline */}
            <div style={{marginBottom:18}}>
              <AgentPipeline agentStatus={agentSt} t={t}/>
            </div>
            <div style={{display:"flex",gap:10,marginBottom:14}}>
              <div style={{position:"relative",flex:1}}>
                <Globe size={13} style={{position:"absolute",left:12,top:"50%",transform:"translateY(-50%)",color:t.muted}}/>
                <input value={target} onChange={e=>setTarget(e.target.value)}
                  onKeyDown={e=>e.key==="Enter"&&!loading&&startScan()}
                  placeholder="Enter domain or IP address…"
                  style={{width:"100%",paddingLeft:34,paddingRight:16,paddingTop:10,paddingBottom:10,
                          background:`${t.muted}10`,border:`1px solid ${t.border}`,borderRadius:10,
                          color:t.text,fontFamily:"inherit",fontSize:13,outline:"none",
                          transition:"border 0.2s",boxSizing:"border-box"}}/>
              </div>
              <motion.button onClick={startScan} disabled={loading} whileTap={{scale:0.95}} whileHover={{scale:1.02}}
                style={{padding:"10px 24px",borderRadius:10,fontSize:13,fontWeight:700,
                        background:loading?"#374151":"linear-gradient(135deg,#1d4ed8,#4f46e5)",color:"#fff",
                        border:"none",cursor:loading?"not-allowed":"pointer",display:"flex",alignItems:"center",gap:7,
                        boxShadow:loading?"none":"0 0 20px rgba(99,102,241,0.35)"}}>
                {loading?<><motion.span animate={{opacity:[1,0,1]}} transition={{repeat:Infinity,duration:0.7}}>●</motion.span>Scanning</>:<><Play size={14}/>Scan</>}
              </motion.button>
              {loading && (
                <motion.button onClick={stopScan} whileTap={{scale:0.95}} initial={{opacity:0,scale:0.8}} animate={{opacity:1,scale:1}}
                  style={{padding:"10px 18px",borderRadius:10,fontSize:13,fontWeight:700,border:`1px solid ${t.red}`,
                          background:`${t.red}15`,color:t.red,cursor:"pointer",display:"flex",alignItems:"center",gap:7}}>
                  <Square size={14}/>Stop
                </motion.button>
              )}
            </div>
            {/* Stats */}
            <div style={{display:"grid",gridTemplateColumns:"repeat(5,1fr)",gap:10}}>
              {[["CRITICAL",counts.critical,t.red],["HIGH",counts.high,t.orange],["MEDIUM",counts.medium,t.yellow],["LOW",counts.low,t.green],["EVENTS",logs.length,t.blue]].map(([l,v,c])=>(
                <div key={l} style={{textAlign:"center",padding:"10px 6px",borderRadius:10,background:`${c}0a`,border:`1px solid ${c}20`}}>
                  <motion.div style={{fontSize:22,fontWeight:700,color:c}} animate={{scale:v>0?[1,1.08,1]:1}} transition={{duration:0.25}}>{v}</motion.div>
                  <div style={{fontSize:9,color:t.muted,marginTop:2,letterSpacing:"0.08em"}}>{l}</div>
                </div>
              ))}
            </div>
          </GlassCard>
        </motion.div>

        {/* ── TABS ───────────────────────────────────────────────────────────── */}
        <div style={{display:"flex",gap:3,marginBottom:20,padding:4,borderRadius:12,background:`${t.muted}0a`,border:`1px solid ${t.border}`}}>
          {TABS.map(tb=>(
            <button key={tb} onClick={()=>setTab(tb)}
              style={{flex:1,padding:"8px 4px",borderRadius:9,fontSize:10,fontWeight:700,
                      textTransform:"capitalize",letterSpacing:"0.05em",border:"none",cursor:"pointer",
                      transition:"all 0.2s",fontFamily:"inherit",
                      background:tab===tb?"linear-gradient(135deg,#1d4ed8,#4f46e5)":"transparent",
                      color:tab===tb?"#fff":t.muted,
                      boxShadow:tab===tb?"0 0 16px rgba(99,102,241,0.3)":"none"}}>
              {tb}
            </button>
          ))}
        </div>

        <AnimatePresence mode="wait">

          {/* ── DASHBOARD ────────────────────────────────────────────────────── */}
          {tab==="dashboard" && (
            <motion.div key="dash" variants={stagger} initial="hidden" animate="show" exit={{opacity:0}}>
              {/* Score + Kill Chain */}
              <div style={{display:"grid",gridTemplateColumns:"240px 1fr",gap:16,marginBottom:16}}>
                <motion.div variants={scaleIn}>
                  <GlassCard t={t} style={{display:"flex",flexDirection:"column",alignItems:"center",justifyContent:"center",minHeight:200}}>
                    <SectionTitle icon={Zap} label="Threat Score" color={t.yellow} t={t}/>
                    <ScoreGauge score={threatScore} t={t}/>
                    {blueData?.dwell_time_estimate && <p style={{fontSize:9,color:t.muted,marginTop:8}}>Dwell: {blueData.dwell_time_estimate}</p>}
                  </GlassCard>
                </motion.div>
                <motion.div variants={scaleIn}>
                  <GlassCard t={t} style={{minHeight:200}}>
                    <SectionTitle icon={Activity} label="Attack Lifecycle" color={t.purple} t={t}/>
                    <KillChain stages={blueData?.kill_chain_stages} story={blueData?.attack_story} t={t}/>
                  </GlassCard>
                </motion.div>
              </div>

              {/* Charts */}
              <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:16,marginBottom:16}}>
                {sevPie.length>0 && (
                  <motion.div variants={fadeUp}>
                    <GlassCard t={t}>
                      <SectionTitle icon={AlertCircle} label="Severity Distribution" color={t.red} t={t}/>
                      <ResponsiveContainer width="100%" height={220}>
                        <PieChart>
                          <Pie
                            data={sevPie}
                            dataKey="value"
                            cx="50%"
                            cy="55%"
                            outerRadius={72}
                            innerRadius={32}
                            paddingAngle={3}
                            label={({cx,cy,midAngle,outerRadius,name,value})=>{
                              const RADIAN=Math.PI/180;
                              const sin=Math.sin(-midAngle*RADIAN);
                              const cos=Math.cos(-midAngle*RADIAN);
                              const mx=cx+(outerRadius+12)*cos;
                              const my=cy+(outerRadius+12)*sin;
                              const ex=cx+(outerRadius+28)*cos;
                              const ey=cy+(outerRadius+28)*sin;
                              const anchor=cos>=0?"start":"end";
                              const col=PIE_COLS[sevPie.findIndex(d=>d.name===name)];
                              return(
                                <g>
                                  <path d={`M${mx},${my}L${ex},${ey}`} stroke={col} strokeWidth={1} fill="none" opacity={0.6}/>
                                  <text x={ex+(cos>=0?4:-4)} y={ey} textAnchor={anchor}
                                    dominantBaseline="central" fontSize={10}
                                    fill={col} fontFamily="inherit" fontWeight="600">
                                    {`${name}:${value}`}
                                  </text>
                                </g>
                              );
                            }}
                            labelLine={false}
                          >
                            {sevPie.map((_,i)=><Cell key={i} fill={PIE_COLS[i]}/>)}
                          </Pie>
                          <Tooltip
                            contentStyle={{background:t.surface,border:`1px solid ${t.border}`,borderRadius:8,fontFamily:"inherit",fontSize:11}}
                            formatter={(value,name)=>[value,name.charAt(0).toUpperCase()+name.slice(1)]}
                          />
                        </PieChart>
                      </ResponsiveContainer>
                    </GlassCard>
                  </motion.div>
                )}
                {agentBar.length>0 && (
                  <motion.div variants={fadeUp}>
                    <GlassCard t={t}>
                      <SectionTitle icon={Database} label="Agent Activity" color={t.purple} t={t}/>
                      <ResponsiveContainer width="100%" height={170}>
                        <BarChart data={agentBar} margin={{top:5,right:10,bottom:5,left:-20}}>
                          <CartesianGrid stroke={`${t.muted}18`}/>
                          <XAxis dataKey="agent" tick={{fill:t.muted,fontSize:9}} tickLine={false}/>
                          <YAxis tick={{fill:t.muted,fontSize:9}} tickLine={false}/>
                          <Tooltip contentStyle={{background:t.surface,border:`1px solid ${t.border}`,borderRadius:8,fontFamily:"inherit"}}/>
                          <Bar dataKey="count" fill={t.purple} radius={[4,4,0,0]}/>
                        </BarChart>
                      </ResponsiveContainer>
                    </GlassCard>
                  </motion.div>
                )}
              </div>

              {/* MITRE Matrix */}
              <motion.div variants={fadeUp} style={{marginBottom:16}}>
                <GlassCard t={t}>
                  <SectionTitle icon={Target} label="MITRE ATT&CK® Coverage" color={t.red} t={t}/>
                  <MitreMatrix threats={blueData?.detected_threats} t={t}/>
                </GlassCard>
              </motion.div>

              {/* Triage + Ports */}
              <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:16,marginBottom:16}}>
                {triage && (
                  <motion.div variants={fadeUp}>
                    <GlassCard t={t}>
                      <SectionTitle icon={Eye} label="Triage Assessment" color={t.green} t={t}/>
                      <div style={{display:"flex",flexDirection:"column",gap:8,fontSize:11}}>
                        {[["Target Type",triage.target_type],["Sector",triage.sector],["Threat Surface",triage.threat_surface],["Initial Risk",triage.initial_risk],["Scan Depth",triage.scan_depth]].map(([k,v])=>v&&(
                          <div key={k} style={{display:"flex",justifyContent:"space-between"}}>
                            <span style={{color:t.muted}}>{k}</span>
                            <strong style={{color:k==="Initial Risk"?SEV_COLOR(t,v):t.text}}>{v}</strong>
                          </div>
                        ))}
                        {triage.compliance_frameworks?.length>0 && (
                          <div style={{display:"flex",flexWrap:"wrap",gap:5,marginTop:4}}>
                            {triage.compliance_frameworks.map(f=><span key={f} style={{fontSize:9,padding:"2px 8px",borderRadius:99,background:`${t.blue}18`,color:t.blue,border:`1px solid ${t.blue}25`}}>{f}</span>)}
                          </div>
                        )}
                      </div>
                    </GlassCard>
                  </motion.div>
                )}
                {redData?.open_ports?.length>0 && (
                  <motion.div variants={fadeUp}>
                    <GlassCard t={t}>
                      <SectionTitle icon={Network} label={`Open Ports (${redData.open_ports.length})`} color={t.blue} t={t}/>
                      <div style={{display:"flex",flexWrap:"wrap",gap:6,marginBottom:10}}>
                        {redData.open_ports.map((p,i)=>{
                          const risky=[21,23,25,110,143,445,3306,3389,5432,5984,6379,9200,27017].includes(p.port);
                          return (
                            <span key={i} style={{fontFamily:"monospace",fontSize:10,padding:"4px 9px",borderRadius:7,
                                                  background:risky?`${t.red}18`:`${t.muted}0f`,
                                                  border:`1px solid ${risky?t.red+"35":t.border}`,
                                                  color:risky?t.red:t.muted}}>
                              {p.port}<span style={{opacity:.55}}>/{p.service}</span>
                            </span>
                          );
                        })}
                      </div>
                      {redData.geolocation?.location && (
                        <p style={{fontSize:10,color:t.muted}}>📍 {redData.geolocation.location} — {redData.geolocation.org}</p>
                      )}
                      {redData.technologies?.length>0 && (
                        <div style={{marginTop:8,display:"flex",flexWrap:"wrap",gap:5}}>
                          {redData.technologies.map((tech,i)=>(
                            <span key={i} style={{fontSize:9,padding:"2px 8px",borderRadius:99,background:`${t.blue}12`,color:t.blue,border:`1px solid ${t.blue}20`}}>{tech}</span>
                          ))}
                        </div>
                      )}
                    </GlassCard>
                  </motion.div>
                )}
              </div>

              {/* Report export */}
              {report && (
                <motion.div variants={fadeUp}>
                  <GlassCard t={t}>
                    <SectionTitle icon={FileText} label="Export Report" color={t.green} t={t}/>
                    <div style={{display:"flex",gap:10,flexWrap:"wrap"}}>
                      <motion.button whileHover={{scale:1.02}} whileTap={{scale:0.97}} onClick={()=>exportJSON({triage,red_findings:redData,blue_analysis:blueData,containment:contain,incident_report:report,scan_id:scanId,target},target,scanId)}
                        style={{display:"flex",alignItems:"center",gap:7,padding:"9px 20px",borderRadius:10,fontSize:11,fontWeight:700,cursor:"pointer",background:`${t.blue}15`,color:t.blue,border:`1px solid ${t.blue}30`,fontFamily:"inherit"}}>
                        <Download size={13}/>Export JSON
                      </motion.button>
                      <motion.button whileHover={{scale:1.02}} whileTap={{scale:0.97}} onClick={()=>exportHTML(report,redData,target)}
                        style={{display:"flex",alignItems:"center",gap:7,padding:"9px 20px",borderRadius:10,fontSize:11,fontWeight:700,cursor:"pointer",background:`${t.green}15`,color:t.green,border:`1px solid ${t.green}30`,fontFamily:"inherit"}}>
                        <FileText size={13}/>Export HTML
                      </motion.button>
                    </div>
                  </GlassCard>
                </motion.div>
              )}

              {!logs.length && !loading && (
                <motion.div variants={fadeUp} style={{textAlign:"center",padding:"60px 0"}}>
                  <Shield size={48} style={{color:t.muted,margin:"0 auto 16px",display:"block"}}/>
                  <p style={{color:t.muted,fontSize:13}}>Enter a target domain or IP and click <strong>Scan</strong> to begin</p>
                </motion.div>
              )}
            </motion.div>
          )}

          {/* ── FEED ─────────────────────────────────────────────────────────── */}
          {tab==="feed" && (
            <motion.div key="feed" initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}}>
              <GlassCard t={t}>
                <SectionTitle icon={Terminal} label={`Live Event Feed (${logs.length} events)`} color={t.blue} t={t}/>
                <div ref={feedRef} style={{maxHeight:"65vh",overflowY:"auto"}}>
                  <motion.div variants={stagger} initial="hidden" animate="show">
                    {logs.length===0?<p style={{color:t.muted,fontSize:11,padding:"32px 0",textAlign:"center"}}>No events yet. Start a scan.</p>
                      :logs.map((l,i)=><FeedItem key={i} evt={l} t={t}/>)}
                  </motion.div>
                </div>
              </GlassCard>
            </motion.div>
          )}

          {/* ── THREATS ──────────────────────────────────────────────────────── */}
          {tab==="threats" && (
            <motion.div key="threats" initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} style={{display:"flex",flexDirection:"column",gap:16}}>
              <GlassCard t={t}>
                <SectionTitle icon={AlertTriangle} label={`CVEs & Vulnerabilities (${redData?.vulnerabilities?.length||0})`} color={t.red} t={t}/>
                <CVEList vulns={redData?.vulnerabilities} t={t}/>
              </GlassCard>

              {blueData?.mitigations && (
                <GlassCard t={t}>
                  <SectionTitle icon={Lock} label="Mitigation Roadmap" color={t.green} t={t}/>
                  <div style={{display:"grid",gridTemplateColumns:"1fr 1fr 1fr",gap:16}}>
                    {[["⚡ Quick Wins",t.green,"quick_wins"],["📅 Short Term",t.yellow,"short_term"],["🗓 Long Term",t.blue,"long_term"]].map(([label,color,key])=>(
                      <div key={key}>
                        <p style={{fontSize:10,fontWeight:700,color,marginBottom:8}}>{label}</p>
                        <div style={{display:"flex",flexDirection:"column",gap:5}}>
                          {(blueData.mitigations[key]||[]).map((item,i)=>(
                            <motion.div key={i} initial={{opacity:0,x:-6}} animate={{opacity:1,x:0}} transition={{delay:i*0.04}}
                              style={{display:"flex",gap:6,fontSize:10,color:t.text,lineHeight:1.4,alignItems:"flex-start"}}>
                              <ChevronRight size={10} style={{color,marginTop:2,flexShrink:0}}/>
                              {item}
                            </motion.div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                  {blueData.mitigations.compliance_gaps?.length>0 && (
                    <div style={{marginTop:14,paddingTop:14,borderTop:`1px solid ${t.border}`}}>
                      <p style={{fontSize:10,fontWeight:700,color:t.orange,marginBottom:6}}>⚠ Compliance Gaps</p>
                      <div style={{display:"flex",flexWrap:"wrap",gap:6}}>
                        {blueData.mitigations.compliance_gaps.map((g,i)=>(
                          <span key={i} style={{fontSize:9,padding:"3px 9px",borderRadius:99,background:`${t.orange}15`,color:t.orange,border:`1px solid ${t.orange}25`}}>{g}</span>
                        ))}
                      </div>
                    </div>
                  )}
                </GlassCard>
              )}

              {blueData?.sigma_rules?.length>0 && (
                <GlassCard t={t}>
                  <SectionTitle icon={Terminal} label="Sigma Detection Rules" color={t.purple} t={t}/>
                  {blueData.sigma_rules.map((rule,i)=>(
                    <pre key={i} style={{fontSize:9.5,padding:12,borderRadius:9,marginBottom:8,overflowX:"auto",
                                         background:dark?"#0f172a":"#f8fafc",color:dark?"#a5f3fc":t.purple,
                                         border:`1px solid ${t.border}`,lineHeight:1.7,fontFamily:"'Space Mono',monospace"}}>
                      {rule}
                    </pre>
                  ))}
                </GlassCard>
              )}

              {!redData && <p style={{color:t.muted,textAlign:"center",padding:40,fontSize:12}}>Run a scan to see threat analysis.</p>}
            </motion.div>
          )}

          {/* ── MITRE ────────────────────────────────────────────────────────── */}
          {tab==="mitre" && (
            <motion.div key="mitre" initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} style={{display:"flex",flexDirection:"column",gap:16}}>
              <GlassCard t={t}>
                <SectionTitle icon={Target} label="MITRE ATT&CK® Full Matrix" color={t.red} t={t}/>
                <MitreMatrix threats={blueData?.detected_threats} t={t}/>
              </GlassCard>

              {radarData.length>0 && (
                <GlassCard t={t}>
                  <SectionTitle icon={Activity} label="Threat Confidence Radar" color={t.purple} t={t}/>
                  <ResponsiveContainer width="100%" height={260}>
                    <RadarChart data={radarData}>
                      <PolarGrid stroke={`${t.muted}20`}/>
                      <PolarAngleAxis dataKey="subject" tick={{fill:t.muted,fontSize:10}}/>
                      <PolarRadiusAxis angle={30} domain={[0,100]} tick={{fill:t.muted,fontSize:8}}/>
                      <Radar name="Confidence" dataKey="confidence" stroke={t.purple} fill={t.purple} fillOpacity={0.25}/>
                      <Tooltip contentStyle={{background:t.surface,border:`1px solid ${t.border}`,borderRadius:8,fontFamily:"inherit"}}/>
                    </RadarChart>
                  </ResponsiveContainer>
                </GlassCard>
              )}

              {blueData?.detected_threats?.length>0 && (
                <GlassCard t={t}>
                  <SectionTitle icon={Eye} label="Mapped Detections" color={t.red} t={t}/>
                  <div style={{display:"flex",flexDirection:"column",gap:8}}>
                    {blueData.detected_threats.map((d,i)=>(
                      <motion.div key={i} initial={{opacity:0,x:-8}} animate={{opacity:1,x:0}} transition={{delay:i*0.06}}
                        style={{padding:"10px 12px",borderRadius:10,background:`${SEV_COLOR(t,d.severity)}0f`,border:`1px solid ${SEV_COLOR(t,d.severity)}22`}}>
                        <div style={{display:"flex",justifyContent:"space-between",alignItems:"flex-start",gap:8,marginBottom:4}}>
                          <div>
                            <span style={{fontFamily:"monospace",fontSize:11,fontWeight:700,color:SEV_COLOR(t,d.severity)}}>{d.technique_id}</span>
                            <span style={{fontSize:11,color:t.text,marginLeft:8}}>{d.technique}</span>
                          </div>
                          <div style={{display:"flex",gap:6,alignItems:"center",flexShrink:0}}>
                            <span style={{fontSize:9,color:t.muted}}>{d.confidence}%</span>
                            <Badge sev={d.severity} t={t}/>
                          </div>
                        </div>
                        <p style={{fontSize:10,color:t.muted,lineHeight:1.5,marginBottom:3}}>{d.explanation}</p>
                        {d.detection && <p style={{fontSize:9,color:`${t.muted}80`}}><strong style={{color:t.muted}}>Detect:</strong> {d.detection}</p>}
                      </motion.div>
                    ))}
                  </div>
                </GlassCard>
              )}

              {!blueData && (
                <div style={{textAlign:"center",padding:"32px 0"}}>
                  <Target size={36} style={{color:t.muted,margin:"0 auto 12px",display:"block"}}/>
                  <p style={{color:t.muted,fontSize:12,marginBottom:8}}>
                    {logs.some(l=>l.agent==="blue"&&l.status==="error")
                      ? "⚠ Blue agent failed — check your API key in .env (try LLM_PROVIDER=groq)"
                      : "Run a scan to generate MITRE ATT&CK mapping."}
                  </p>
                </div>
              )}
            </motion.div>
          )}

          {/* ── CONTAINMENT ──────────────────────────────────────────────────── */}
          {tab==="containment" && (
            <motion.div key="contain" initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} style={{display:"flex",flexDirection:"column",gap:16}}>
              {contain ? (
                <>
                  <GlassCard t={t}>
                    <SectionTitle icon={Lock} label={`Containment Actions (${contain.containment_steps?.length||0})`} color={t.red} t={t}/>
                    <div style={{display:"flex",flexDirection:"column",gap:10}}>
                      {(contain.containment_steps||[]).map((a,i)=>(
                        <motion.div key={i} initial={{opacity:0,y:6}} animate={{opacity:1,y:0}} transition={{delay:i*0.07}}
                          style={{padding:"12px 14px",borderRadius:10,background:`${t.muted}08`,border:`1px solid ${t.border}`}}>
                          <div style={{display:"flex",justifyContent:"space-between",alignItems:"flex-start",gap:10,marginBottom:6}}>
                            <span style={{fontWeight:700,fontSize:12,color:t.text}}>{a.action}</span>
                            <Badge sev={a.priority==="P1"?"critical":a.priority==="P2"?"high":"medium"} label={a.priority} t={t}/>
                          </div>
                          <p style={{fontSize:10,color:t.muted,marginBottom:6,lineHeight:1.4}}>{a.rationale}</p>
                          {a.command && <pre style={{fontSize:10,padding:"7px 10px",borderRadius:7,background:dark?"#0f172a":"#f8fafc",color:t.green,border:`1px solid ${t.border}`,overflowX:"auto",fontFamily:"'Space Mono',monospace",margin:"4px 0"}}>{a.command}</pre>}
                          {a.aws_equiv && <pre style={{fontSize:9,padding:"6px 10px",borderRadius:7,background:dark?"#0a1628":"#f0f9ff",color:t.blue,border:`1px solid ${t.blue}20`,overflowX:"auto",fontFamily:"'Space Mono',monospace",margin:"3px 0"}}>{a.aws_equiv}</pre>}
                        </motion.div>
                      ))}
                    </div>
                  </GlassCard>

                  {contain.runbook?.length>0 && (
                    <GlassCard t={t}>
                      <SectionTitle icon={Layers} label="SOC Runbook" color={t.orange} t={t}/>
                      <div style={{display:"flex",flexDirection:"column",gap:16}}>
                        {contain.runbook.map((step,i)=>(
                          <div key={i} style={{display:"flex",gap:14}}>
                            <div style={{width:28,height:28,borderRadius:"50%",flexShrink:0,display:"flex",alignItems:"center",justifyContent:"center",fontSize:11,fontWeight:700,background:`${t.orange}18`,color:t.orange,border:`1px solid ${t.orange}30`}}>{step.step}</div>
                            <div style={{flex:1}}>
                              <p style={{fontWeight:700,fontSize:12,color:t.text,marginBottom:3}}>{step.title}</p>
                              <p style={{fontSize:10,color:t.muted,marginBottom:6}}>⏱ {step.time_estimate} · Owner: {step.owner||"SOC"}</p>
                              {(step.commands||[]).map((cmd,ci)=>(
                                <pre key={ci} style={{fontSize:9.5,padding:"6px 10px",borderRadius:7,marginBottom:4,background:dark?"#0f172a":"#f8fafc",color:dark?"#a5f3fc":t.blue,border:`1px solid ${t.border}`,overflowX:"auto",fontFamily:"'Space Mono',monospace"}}>{cmd}</pre>
                              ))}
                              {step.verify && <p style={{fontSize:9,color:`${t.muted}80`,marginTop:4}}>✓ Verify: {step.verify}</p>}
                            </div>
                          </div>
                        ))}
                      </div>
                    </GlassCard>
                  )}

                  {contain.escalation_required && (
                    <GlassCard t={t}>
                      <div style={{display:"flex",gap:12,padding:4}}>
                        <AlertCircle size={18} style={{color:t.red,flexShrink:0,marginTop:2}}/>
                        <div>
                          <p style={{fontWeight:700,color:t.red,fontSize:12,marginBottom:4}}>Escalation Required</p>
                          <p style={{fontSize:11,color:t.muted,lineHeight:1.5}}>{contain.escalation_reason}</p>
                          {contain.escalation_contacts?.length>0 && <p style={{fontSize:10,color:t.muted,marginTop:4}}>Notify: {contain.escalation_contacts.join(", ")}</p>}
                        </div>
                      </div>
                    </GlassCard>
                  )}
                </>
              ) : (
                <div style={{textAlign:"center",padding:40}}>
                  <Lock size={36} style={{color:t.muted,margin:"0 auto 12px",display:"block"}}/>
                  <p style={{color:t.muted,fontSize:12}}>
                    {logs.some(l=>l.agent==="containment"&&l.status==="error")
                      ? "⚠ Containment agent failed — set LLM_PROVIDER=groq and GROQ_API_KEY in .env"
                      : "Run a scan to generate the containment plan."}
                  </p>
                </div>
              )}
            </motion.div>
          )}

          {/* ── REPORT ───────────────────────────────────────────────────────── */}
          {tab==="report" && (
            <motion.div key="report" initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} style={{display:"flex",flexDirection:"column",gap:16}}>
              {report ? (
                <>
                  <GlassCard t={t}>
                    <div style={{display:"flex",justifyContent:"space-between",alignItems:"flex-start",marginBottom:16,flexWrap:"wrap",gap:10}}>
                      <div>
                        <SectionTitle icon={FileText} label="Incident Report" color={t.green} t={t}/>
                        <p style={{fontSize:10,color:t.muted}}>{report.report_metadata?.report_id} · {report.report_metadata?.date} · {report.report_metadata?.classification}</p>
                      </div>
                      <div style={{display:"flex",gap:8}}>
                        <motion.button whileTap={{scale:0.96}} onClick={()=>exportJSON({triage,red_findings:redData,blue_analysis:blueData,containment:contain,incident_report:report},target,scanId)}
                          style={{display:"flex",alignItems:"center",gap:6,padding:"7px 14px",borderRadius:8,fontSize:10,fontWeight:700,cursor:"pointer",background:`${t.blue}15`,color:t.blue,border:`1px solid ${t.blue}25`,fontFamily:"inherit"}}>
                          <Download size={11}/>JSON
                        </motion.button>
                        <motion.button whileTap={{scale:0.96}} onClick={()=>exportHTML(report,redData,target)}
                          style={{display:"flex",alignItems:"center",gap:6,padding:"7px 14px",borderRadius:8,fontSize:10,fontWeight:700,cursor:"pointer",background:`${t.green}15`,color:t.green,border:`1px solid ${t.green}25`,fontFamily:"inherit"}}>
                          <FileText size={11}/>HTML
                        </motion.button>
                      </div>
                    </div>
                    <Badge sev={report.incident_severity?.includes("P1")?"critical":report.incident_severity?.includes("P2")?"high":"medium"} label={report.incident_severity} t={t}/>
                    <div style={{marginTop:14,padding:14,borderRadius:10,background:`${t.muted}08`,border:`1px solid ${t.border}`}}>
                      <p style={{fontSize:9,color:t.muted,marginBottom:6,textTransform:"uppercase",letterSpacing:"0.08em"}}>Executive Summary</p>
                      <p style={{fontSize:12,color:t.text,lineHeight:1.7}}>{report.executive_summary}</p>
                    </div>
                    {report.impact_assessment && (
                      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr 1fr",gap:10,marginTop:12}}>
                        {[["Confidentiality",report.impact_assessment.confidentiality_impact],["Integrity",report.impact_assessment.integrity_impact],["Availability",report.impact_assessment.availability_impact]].map(([k,v])=>(
                          <div key={k} style={{textAlign:"center",padding:"10px 8px",borderRadius:9,background:`${t.muted}08`,border:`1px solid ${t.border}`}}>
                            <p style={{fontSize:9,color:t.muted,marginBottom:4}}>{k}</p>
                            <Badge sev={v==="high"?"high":v==="medium"?"medium":"low"} label={v||"N/A"} t={t}/>
                          </div>
                        ))}
                      </div>
                    )}
                  </GlassCard>

                  {report.response_actions?.length>0 && (
                    <GlassCard t={t}>
                      <SectionTitle icon={CheckCircle} label="Response Actions" color={t.green} t={t}/>
                      <div style={{display:"flex",flexDirection:"column",gap:6}}>
                        {report.response_actions.map((a,i)=>(
                          <motion.div key={i} initial={{opacity:0,x:-6}} animate={{opacity:1,x:0}} transition={{delay:i*0.04}}
                            style={{display:"flex",alignItems:"flex-start",gap:10,padding:"9px 12px",borderRadius:9,background:`${t.muted}06`,border:`1px solid ${t.border}`}}>
                            <Badge sev={a.priority==="P1"?"critical":a.priority==="P2"?"high":"medium"} label={a.priority} t={t}/>
                            <div style={{flex:1}}>
                              <p style={{fontSize:11,fontWeight:700,color:t.text,marginBottom:2}}>{a.action}</p>
                              <p style={{fontSize:9,color:t.muted}}>Owner: {a.owner} · Deadline: {a.deadline} · ~{a.effort_hours}h</p>
                            </div>
                          </motion.div>
                        ))}
                      </div>
                    </GlassCard>
                  )}

                  {report.recommendations?.length>0 && (
                    <GlassCard t={t}>
                      <SectionTitle icon={BookOpen} label="Recommendations" color={t.blue} t={t}/>
                      <ul style={{display:"flex",flexDirection:"column",gap:7,paddingLeft:0,listStyle:"none"}}>
                        {report.recommendations.map((r,i)=>(
                          <motion.li key={i} initial={{opacity:0}} animate={{opacity:1}} transition={{delay:i*0.04}}
                            style={{display:"flex",gap:8,fontSize:11,color:t.text,lineHeight:1.5,alignItems:"flex-start"}}>
                            <ChevronRight size={12} style={{color:t.blue,flexShrink:0,marginTop:2}}/>
                            {r}
                          </motion.li>
                        ))}
                      </ul>
                    </GlassCard>
                  )}

                  {report.lessons_learned?.length>0 && (
                    <GlassCard t={t}>
                      <SectionTitle icon={BookOpen} label="Lessons Learned" color={t.yellow} t={t}/>
                      <ul style={{display:"flex",flexDirection:"column",gap:7,paddingLeft:0,listStyle:"none"}}>
                        {report.lessons_learned.map((l,i)=>(
                          <li key={i} style={{display:"flex",gap:8,fontSize:11,color:t.muted,lineHeight:1.5,alignItems:"flex-start"}}>
                            <ChevronRight size={12} style={{color:t.yellow,flexShrink:0,marginTop:2}}/>
                            {l}
                          </li>
                        ))}
                      </ul>
                    </GlassCard>
                  )}
                </>
              ) : <p style={{color:t.muted,textAlign:"center",padding:40,fontSize:12}}>Complete a scan to view the NIST SP 800-61 incident report.</p>}
            </motion.div>
          )}
        </AnimatePresence>
      </main>
    </div>
  );
}
