const $=id=>document.getElementById(id);
let rows=[],busy=false;
const status=text=>{$("status").textContent=text};
const read=(id)=>$(id).files[0];
function field(k) { return $(k).value.trim(); }
function download(name,data) {
  const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
  const el=document.createElement("a");el.href=url;el.download=name;el.click();
  setTimeout(()=>URL.revokeObjectURL(url),2000);
}
async function digestFile() {
  const f=read("file");
  if(!f||f.size>32000000)throw Error("Select a local file of no more than 32 MB.");
  return sha(await f.arrayBuffer());
}
async function jsonInput(key,required) {
  const f=read(key);
  if(!f&&!required)return undefined;
  if(!f||f.size>2000000)throw Error("Select a local JSON document of no more than 2 MB.");
  try {return JSON.parse(await f.text())} catch {throw Error("The selected JSON document could not be parsed.")}
}
function show(report,text) {
  $("report").textContent=JSON.stringify(report,null,2);
  status(text);
}
function act(id,fn) {
  $(id).onclick=async()=>{
    if(busy)return;
    if(!globalThis.crypto?.subtle){status("Use HTTPS, localhost, or a browser with secure local Web Crypto support.");return}
    busy=true;
    try {await fn()} catch(e){status(e instanceof Error?e.message:"Could not complete this step.")}
    finally{busy=false;}
  };
}
act("add",async()=>{const r=await append(rows,{action:"ingest",actor:field("actor"),case:field("case"),evidence:field("evidence"),value:await digestFile()});
  rows=r.staged;show(r.report,"Evidence hashed locally and added.")});
act("transfer",async()=>{const r=await append(rows,{action:"transfer",actor:field("actor"),case:field("case"),evidence:field("evidence"),value:field("target")});
  rows=r.staged;show(r.report,"Custody transfer recorded.")});
act("match",async()=>{const r=await verify(rows), match=r.inventory.find(x=>x.case===field("case")&&x.evidence===field("evidence"));
  if(!match)throw Error("No matching case/evidence ID.");
  const equal=match.digest===await digestFile();show(r,equal?"Selected bytes match the evidence digest.":"Selected bytes do not match the evidence digest.")});
act("load",async()=>{const [candidate,checkpoint]=await Promise.all([jsonInput("manifest",true),jsonInput("checkpoint",false)]);
  const r=await verify(candidate,checkpoint);rows=candidate;show(r,checkpoint?"Manifest and independent checkpoint verified.":"Manifest chain verified; no trusted checkpoint supplied.")});
act("save",async()=>{await verify(rows);download("custody-manifest.json",rows);status("Manifest download requested.")});
act("pin",async()=>{await verify(rows);download("custody-checkpoint.json",head(rows));status("Checkpoint download requested. Keep it separately.")});
