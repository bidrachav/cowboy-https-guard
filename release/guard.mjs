import { execFileSync as exec } from 'node:child_process';
import { readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { setTimeout as pause } from 'node:timers/promises';

const env = process.env;
const repo = 'bidrachav/cowboy-https-guard';
const base = 'b30c8a9283c89e0782f09b2a3e36585c9426bc06';
const git = (...args) => exec('git', args, {encoding:'utf8'}).trim();
const gh = (...args) => exec('gh', args, {encoding:'utf8'}).trim();
const api = path => JSON.parse(gh('api', 'repos/'+repo+'/'+path));
const output = (key, value) => appendFileSync(env.GITHUB_OUTPUT, key+'='+value+'\n');
const files = ['cowboy-https-guard.php','admin.php','README.md','tests/check.php'];
const read = file => readFileSync(file,'utf8');
const version = /^\d+(?:\.\d+){1,3}$/;
const tool = read(files[0]);
const pin = tool.match(/^const COMPATIBLE = '([\d.]+)';/m)[1];
const current = tool.match(/^ \* Version: (\d+\.\d+\.\d+)$/m)[1];
const target = env.COWBOY_VERSION;
const mode = process.argv[2];
assert(version.test(target) && target.length<=32);
const parts = current.split('.');
if (target !== pin) parts[2] = String(Number(parts[2])+1);
const next = parts.join('.');
function prepare() {
    if (target !== pin) {
        const a = target.split('.').map(Number), b = pin.split('.').map(Number);
        const i = a.findIndex((x,j) => x !== (b[j]??-1));
        assert(i>=0 && a[i] > (b[i]??-1),'Expected a newer Cowboy release');
    }
    for (const file of files) {
        let source = read(file);
        assert(source.includes(pin), 'Missing compatibility marker in '+file);
        if (file===files[0]) source=source.replace(' * Version: '+current,' * Version: '+next);
        writeFileSync(file,source.replaceAll(pin,target));
    }
    console.log('Guard '+next+' for Cowboy '+target);
}
function commit(tree, parent, message) {
    return git('commit-tree',tree,'-p',parent,'-m',message);
}
function snapshot() {
    const head=git('rev-parse','HEAD');
    assert.equal(head,env.GITHUB_SHA);
    assert.equal(git('status','--porcelain','--untracked-files=no'),'');
    const date=git('show','-s','--format=%cI',head);
    for (const prefix of ['GIT_AUTHOR','GIT_COMMITTER']) {
        env[prefix+'_NAME']='github-actions[bot]';
        env[prefix+'_EMAIL']='41898282+github-actions[bot]@users.noreply.github.com';
        env[prefix+'_DATE']=date;
    }
    prepare();
    git('add','--',...files);
    const tree=git('write-tree');
    const candidate=target===pin ? head : commit(tree,head,'Support Cowboy MCP '+target+' in Guard '+next);
    const instruction='.github/copilot-instructions.md';
    git('update-index','--add','--cacheinfo','100644,'+git('rev-parse',base+':'+instruction)+','+instruction);
    const review=commit(git('write-tree'),base,'Review Guard '+next+' for Cowboy '+target);
    assert.equal(git('diff','--name-only',candidate,review),instruction);
    const branch='guard-review/'+review;
    const paths=git('diff','--name-only',base,review).split('\n');
    return {candidate,review,branch,paths};
}
function verifiedPR(ctx,number) {
    assert(/^\d+$/.test(String(number)));
    const pr=api('pulls/'+number);
    assert.equal(pr.base.sha,base);
    assert.equal(pr.base.ref,'review/security-base');
    assert.equal(pr.head.repo.full_name,repo);
    assert.equal(pr.head.sha,ctx.review);
    assert.equal(pr.head.ref,ctx.branch);
    assert.equal(pr.changed_files,ctx.paths.length);
    assert.equal(pr.state,'open');
    return pr;
}
async function request(ctx) {
    const {review,branch}=ctx;
    assert.equal(api('git/ref/heads/review/security-base').object.sha,base);
    git('push','origin',review+':refs/heads/'+branch);
    const find=()=>api('pulls?state=all&base=review%2Fsecurity-base&head=bidrachav%3A'+encodeURIComponent(branch));
    let prs=find();
    if (!prs.length) {
        gh('pr','create','--base','review/security-base','--head',branch,
            '--title','Security review of Guard '+next+' for Cowboy MCP '+target,
            '--body','Review only. Never merge this snapshot. Perform a full security and correctness review of every file, including outbound controls, WordPress administration, tests and release automation. Identify all findings and list reviewed files.');
        prs=find();
    }
    assert.equal(prs.length,1);
    const pr=verifiedPR(ctx,prs[0].number);
    console.log(pr.html_url);
    output('pr',pr.number);
    // Owner-side automation requests Copilot. PR creation alone is not approval.
    const started=api('commits/'+review+'/check-runs?per_page=100').check_runs
        .some(c=>c.name==='copilot-pull-request-reviewer');
    output('started',String(started));
    if (!started) appendFileSync(env.GITHUB_STEP_SUMMARY,
        'Waiting for the signed-in Copilot reviewer request on '+pr.html_url+'. No publication. The next scheduled check will resume.\n');
}
if (mode==='prepare') prepare();
else if (mode==='request') await request(snapshot());
else if (mode==='self-test') selfTest();
else if (mode==='verdict' || mode==='publish') {
    const ctx=snapshot();
    const number=env.REVIEW_PR;
    verifiedPR(ctx,number);
    let reviews;
    for (let attempt=0; ; attempt++) {
        const checks=api('commits/'+ctx.review+'/check-runs?per_page=100').check_runs
            .filter(c=>c.name==='copilot-pull-request-reviewer');
        if (checks.length===1 && checks[0].status==='completed') {
            assert.equal(checks[0].conclusion,'success','Copilot did not finish successfully');
            // GitHub may complete the check shortly before persisting the review.
            reviews=api('pulls/'+number+'/reviews?per_page=100');
            if (reviews.length) break;
        }
        assert(attempt<(mode==='verdict'?50:4) && (checks.length || attempt<5),
            'No completed Copilot review. Publication blocked.');
        await pause(30000);
    }
    const pr=verifiedPR(ctx,number);
    assert(clean(ctx,reviews,pr.review_comments),'Missing, incomplete or non-clean Copilot verdict. Publication blocked.');
    console.log('Verified clean full review for '+ctx.review);
    if (mode==='publish') publish(ctx,pr);
} else throw Error('Unknown mode');

function clean(ctx,reviews,comments) {
    if (comments!==0 || reviews.length!==1) return false;
    const r=reviews[0];
    if (r.user?.id!==175728472 || r.user.login!=='copilot-pull-request-reviewer[bot]'
        || r.state!=='COMMENTED' || r.commit_id!==ctx.review) return false;
    const body=(r.body||'').replaceAll('\u200b','').replaceAll('\r','');
    const covered=new Set([...body.matchAll(/^\| \x60([^\x60\n]+)\x60 \|/gm)].map(m=>m[1]));
    return /^### 🟢 Approval recommended$/m.test(body)
        && /^\*\*No open issues\*\*/m.test(body)
        && !/Changes recommended|skipped files|could not review/i.test(body)
        && ctx.paths.every(p=>covered.has(p));
}

function selfTest() {
    const ctx={review:'test',paths:['file.php']};
    const r={user:{id:175728472,login:'copilot-pull-request-reviewer[bot]'},state:'COMMENTED',
        commit_id:'test',body:"### 🟢 Approval recommended\n**No open issues** 🎉\n| \x60file.php\x60 | OK |"};
    assert(clean(ctx,[r],0));
    for (const change of [{user:{}},{commit_id:'old'},{body:''},{state:'DISMISSED'},
        {body:r.body+'\nChanges recommended'},{body:r.body.replace('file.php','other.php')}]) {
        assert(!clean(ctx,[{...r,...change}],0));
    }
    assert(!clean(ctx,[r],1) && !clean(ctx,[],0) && !clean(ctx,[r,r],0));
}

function publish(ctx,pr) {
    assert.equal(env.GITHUB_EVENT_NAME,'schedule');
    assert.equal(env.GITHUB_REF,'refs/heads/main');
    assert.equal(env.GITHUB_REPOSITORY,repo);
    assert.notEqual(target,pin);
    const tag='v'+next;
    const zip='cowboy-https-guard.zip';
    const main=()=>api('git/ref/heads/main').object.sha;
    const start=main();
    assert(start===env.GITHUB_SHA || start===ctx.candidate,'Main changed. Retest before publishing.');
    git('archive','--format=zip','--prefix=cowboy-https-guard/','-o',zip,ctx.candidate,...files.slice(0,3));
    // Update both refs together. Never replace a tag or move a different main.
    // Rerunning a failed upload from the original run reuses this exact pair.
    assert.equal(git('rev-parse',ctx.candidate+'^'),env.GITHUB_SHA);
    if (start===env.GITHUB_SHA) {
        git('push','--atomic','--force-with-lease=refs/heads/main:'+env.GITHUB_SHA,
            'origin',ctx.candidate+':refs/heads/main',ctx.candidate+':refs/tags/'+tag);
    }
    assert.equal(api('git/ref/tags/'+tag).object.sha,ctx.candidate);
    const existing=api('releases?per_page=100').find(r=>r.tag_name===tag);
    if (!existing) {
        gh('release','create',tag,'--verify-tag','--draft','--title','Cowboy HTTPS Guard '+next,
            '--notes','For Cowboy MCP '+target+' with Power Mode off. Requires PHP cURL with TLS. Full review: '+pr.html_url);
    }
    if (!existing || existing.draft) gh('release','upload',tag,zip,'--clobber');
    gh('release','download',tag,'--pattern',zip,'--output','verify.zip');
    assert(readFileSync(zip).equals(readFileSync('verify.zip')),'Release ZIP mismatch');
    assert.equal(main(),ctx.candidate);
    if (!existing || existing.draft) gh('release','edit',tag,'--draft=false','--latest');
    console.log('Published '+tag+' for Cowboy MCP '+target);
}
