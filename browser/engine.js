"use strict";
const zero = "0".repeat(64);
const token = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const hex = /^[a-f0-9]{64}$/;
function stable(x) {
  if (Array.isArray(x)) return "[" + x.map(stable).join(",") + "]";
  if (x && typeof x === "object") return "{" + Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+stable(x[k])).join(",") + "}";
  return JSON.stringify(x);
}
async function sha(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return [...new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256",bytes))].map(b=>b.toString(16).padStart(2,"0")).join("");
}
function normal(value) {
  if (typeof value !== "string" || !token.test(value)) throw Error("Use an opaque 1–64 character identifier.");
  return value;
}
function head(rows, n=rows.length) { return {count:n,head:n?rows[n-1].hash:zero}; }
async function verify(rows,checkpoint) {
  if (!Array.isArray(rows) || rows.length>1000) throw Error("Manifest must contain 0–1,000 events.");
  const known = new Map();
  let previous=zero;
  for (const [i,row] of rows.entries()) {
    if (!row || Object.keys(row).sort().join(",") !== "event,hash") throw Error("Invalid manifest wrapper.");
    const e=row.event;
    if (!e || Object.keys(e).sort().join(",")!=="action,actor,at,case,evidence,previous,seq,value" ||
        e.seq!==i+1 || e.previous!==previous ||
        typeof e.at!=="string" || !Number.isFinite(Date.parse(e.at)) ||
        typeof row.hash!=="string" || !hex.test(row.hash) || row.hash!==await sha(stable(e))) throw Error("Manifest chain failed.");
    for (const k of ["actor","case","evidence"]) normal(e[k]);
    const key=stable([e.case,e.evidence]), old=known.get(key);
    if (e.action==="ingest" && !old && typeof e.value==="string" && hex.test(e.value))
      known.set(key,{case:e.case,evidence:e.evidence,holder:e.actor,digest:e.value});
    else if(e.action==="transfer" && old && e.actor===old.holder && e.value!==e.actor)
      known.set(key,{...old,holder:normal(e.value)});
    else throw Error("Duplicate evidence or invalid custody transition.");
    previous=row.hash;
  }
  if (checkpoint!==undefined) {
    if (!checkpoint || Object.keys(checkpoint).sort().join(",")!=="count,head" ||
        !Number.isInteger(checkpoint.count) || checkpoint.count<0 || checkpoint.count>rows.length ||
        stable(checkpoint)!==stable(head(rows,checkpoint.count))) throw Error("Checkpoint does not match this prefix.");
  }
  return {head:head(rows),inventory:[...known.values()],checkpoint_verified:checkpoint!==undefined};
}
async function append(rows,{action,actor,case:caseId,evidence,value}) {
  if (rows.length>=1000) throw Error("Manifest is at its session limit.");
  const e={action,actor:normal(actor),case:normal(caseId),evidence:normal(evidence),value,
           at:new Date().toISOString(),seq:rows.length+1,previous:head(rows).head};
  const staged=[...rows,{event:e,hash:await sha(stable(e))}];
  return {staged,report:await verify(staged)};
}
if (typeof module!=="undefined") module.exports={verify,append,sha,head};
