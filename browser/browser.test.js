const {test}=require("node:test");
const assert=require("node:assert/strict");
const {createHash,webcrypto}=require("node:crypto");
const fs=require("node:fs");
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const {verify,append,sha,head}=require("./engine.js");
test("build CSP matches executable source and disallows external requests",()=>{
 const html=fs.readFileSync(__dirname+"/index.html","utf8"),
       script=html.match(/<script>([\s\S]*)<\/script>/)[1];
 assert.ok(html.includes("connect-src 'none'"));
 assert.ok(html.includes("sha256-"+createHash("sha256").update(script).digest("base64")));
});
test("a retained checkpoint permits a later authorized custody transfer",async()=>{
 const digest=await sha(new TextEncoder().encode("test-only bytes"));
 let {staged}=await append([],{action:"ingest",case:"CASE",evidence:"EVID",actor:"analyst-a",value:digest});
 const pinned=head(staged);
 ({staged}=await append(staged,{action:"transfer",case:"CASE",evidence:"EVID",actor:"analyst-a",value:"analyst-b"}));
 const r=await verify(staged,pinned);
 assert.equal(r.inventory[0].holder,"analyst-b");assert.equal(r.inventory[0].digest,digest);
 assert.ok(r.checkpoint_verified);
 await assert.rejects(verify(staged.slice(0,0),pinned),/Checkpoint/);
 staged[1].event.value="unexpected";
 await assert.rejects(verify(staged,pinned),/chain/);
});
test("duplicates and wrong custody transfers are rejected",async()=>{
 const req={action:"ingest",case:"CASE",evidence:"EVID",actor:"analyst-a",value:await sha("sample")};
 const {staged}=await append([],req);
 await assert.rejects(append(staged,req),/custody/);
 await assert.rejects(append(staged,{...req,action:"transfer",actor:"other",value:"analyst-b"}),/custody/);
});
