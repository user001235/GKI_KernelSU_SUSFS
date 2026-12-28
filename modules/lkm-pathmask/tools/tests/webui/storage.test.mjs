// Exercise real shell fragments with a local temporary store, never the device.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { runInNewContext } from "node:vm";

const here = new URL("../../../ksu-module/webroot/", import.meta.url);
const app = readFileSync(new URL("app.js", here), "utf8");
const part = (a,b) => {
	const start = app.indexOf(a), end = app.indexOf(b, start + a.length);
	assert(start >= 0 && end > start, a);
	return app.slice(start,end);
};
const base = mkdtempSync(join(tmpdir(), "pm-review-"));
const files = { appProfiles: join(base,"app_profiles.conf"), ruleMode: join(base,"rule_mode.conf"),
	resetBackupDir: join(base,".last-reset-backup"), service: join(base,"fixture.sh") };
writeFileSync(files.ruleMode, "deny\n");
writeFileSync(files.service, "exit 0\n");
let fault = "", calls = 0;
const shell = async command => {
	assert(!/\/data\/adb|insmod\s|rmmod|\/sys\/module/.test(command));
	const fail = fault === "copy" ? "cp() { return 1; }\n" : fault === "move" ? "mv() { return 1; }\n" : "";
	const p = spawnSync("/bin/sh", ["-c", fail + command], {cwd:base, encoding:"utf8", maxBuffer:4*1024*1024});
	if (p.status !== 0) throw Object.assign(new Error("status "+p.status+" "+p.stderr),{errno:p.status});
	if (fault === "truncate" && command.includes("profile_snapshot || exit 22")) return p.stdout.slice(0,-8);
	if (command.includes("#PM_PROFILE_PROBE")) calls++;
	return p.stdout;
};
const ctx = {
	window:{}, files, CONFIGDIR:base, RELOAD_LOCK:join(base,"lock"), execShell:shell, safeExec:shell, TextDecoder, atob,
	mutationBusy:false, savedRuleMode:()=>"deny", currentScope:()=>"deny", t:v=>v,
	runAction:(_,f)=>f(), refreshConfig:async()=>{}, setLogContent:()=>{}, showToast:()=>{}, ruleScopeDraft:"",
	parseSkippedProfilePaths:()=>[], reloadCommand:()=>`
if [ -z "$PATHMASK_PROFILE_REQUEST" ]; then echo restored >> undo.log; exit 0; fi
case "${fault}" in
  mismatch) echo edited > app_profiles.conf ;;
  wrong) echo PATHMASK_APP_PROFILES_OK 000 1; exit 0 ;;
  duplicate) echo PATHMASK_APP_PROFILES_OK "$PATHMASK_PROFILE_REQUEST" 2 ;;
  large) echo PATHMASK_APP_PROFILES_OK "$PATHMASK_PROFILE_REQUEST" 4294967296; exit 0 ;;
  bad) echo PATHMASK_APP_PROFILES_OK "$PATHMASK_PROFILE_REQUEST" bogus; exit 0 ;;
  reload) exit 1 ;;
esac
echo PATHMASK_APP_PROFILES_OK "$PATHMASK_PROFILE_REQUEST" 2`
};
try {
	runInNewContext(readFileSync(new URL("profile-drafts.js",here),"utf8") +
		part("function shellQuote(", "function getKsuBridge(") +
		part("function reloadLockShell(", "function reloadCommand(") +
		part("function snapshotConfBackupShell(", "async function confirmAndRestoreDefaults(") +
		part("async function undoLastReset(", "async function pruneStaleConfigs(") +
		part("function appProfileSnapshotShell(", "appDirectory = window.PathMaskAppDirectory"),ctx);
	const codec=ctx.window.PathMaskProfileDrafts;
	const text=Array.from({length:1500},(_,i)=>"app 0 org.example.app"+i+" 1 0\n"+
		[1,2,3].map(n=>"path /fixture/目录/test-part-"+i+"-"+n+"\n").join("")).join("");
	assert(Buffer.byteLength(text)>131072);
	writeFileSync(files.appProfiles,text);
	const loaded=await ctx.readAppProfileConfig();
	assert.equal(loaded.profiles.size,1500);
	assert.equal(codec.encodeRules(loaded.profiles).pathCount,4500);
	console.log("PASS real snapshot",Buffer.byteLength(text),"bytes, 1500 profiles, 4500 paths");
	fault="truncate";
	await assert.rejects(ctx.readAppProfileConfig());
	fault="";
	assert.equal(codec.decodeRules("#\0\n"),null);
	assert.equal(codec.decodeRules("#\ud800\n"),null);
	const repeated=codec.decodeRulesReport("uid 10100 1 0\npath /a\npath /a\nuid 10101 1 0\npath /a\n");
	assert.equal(repeated.warnings.length,1);
	assert.equal(repeated.profiles.get("uid:10101").paths.length,1);
	console.log("PASS truncated bridge response, NUL, Unicode and per-entry duplicate handling");
	writeFileSync(join(base,"a ' b sample"),"");
	const pattern=base+"/a ' b*";
	const probes=await ctx.probePathStatusMap([pattern,...Array.from({length:50},(_,i)=>base+"/missing"+i)]);
	assert.equal(probes.get(pattern).count,1);
	assert.equal(probes.size,51);
	assert.equal(calls,3);
	console.log("PASS quoted filenames and three probe batches");
	writeFileSync(files.appProfiles,"# before\n");
	await shell(ctx.snapshotConfBackupShell());
	writeFileSync(files.appProfiles,"# after\n");
	fault="copy";
	await assert.rejects(shell(ctx.snapshotConfBackupShell()));
	await assert.rejects(ctx.undoLastReset());
	const backup=join(files.resetBackupDir,"app_profiles.conf");
	assert.equal(readFileSync(backup,"utf8"),"# before\n");
	assert.equal(readFileSync(files.appProfiles,"utf8"),"# after\n");
	fault="";
	await ctx.undoLastReset();
	assert.equal(readFileSync(files.appProfiles,"utf8"),"# before\n");
	assert(!existsSync(files.resetBackupDir));
	console.log("PASS backup and undo copy failures preserve the previous backup");
	const prev=await ctx.readAppProfileConfig();
	await assert.rejects(ctx.writeEncodedAppProfiles("","outdated"));
	fault="move";
	await assert.rejects(ctx.writeEncodedAppProfiles("",prev.fingerprint));
	assert.equal(readFileSync(files.appProfiles,"utf8"),"# before\n");
	console.log("PASS cleanup conflict and rename failure");
	const changes=new Map([["0:org.example.test",{enabled:true,filterDirectory:false,paths:["/fixture/*"]}]]);
	const run=()=>ctx.applyAppProfileChanges(changes,new Map());
	for(const [what,status] of Object.entries({wrong:27,duplicate:27,large:27,bad:27,reload:26,move:28,mismatch:24})){
		fault=what;
		await assert.rejects(run(),e=>e.errno===status);
		assert.equal(readFileSync(files.appProfiles,"utf8"),fault==="mismatch"?"edited\n":"# before\n");
		assert(!existsSync(ctx.RELOAD_LOCK));
		assert(!readdirSync(base).some(n=>n.startsWith(".profile-write.")));
		console.log("PASS transaction fault",what,status);
	}
	assert.equal(readFileSync(join(base,"undo.log"),"utf8"),"restored\n".repeat(7));
	fault="";
	writeFileSync(files.appProfiles,"");
	const ok=await run();
	assert.equal(ok.pathCount,2);
	assert.equal(readFileSync(files.appProfiles,"utf8"),"app 0 org.example.test 1 0\npath /fixture/*\n");
	assert.equal(readFileSync(join(base,"undo.log"),"utf8"),"restored\n".repeat(7));
	console.log("PASS dynamic receipt, successful commit without rollback");
} finally {
	rmSync(base,{recursive:true,force:true});
}
