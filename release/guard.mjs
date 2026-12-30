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
    const requested=()=>api('commits/'+review+'/check-runs').check_runs.some(c=>c.name==='copilot-pull-request-reviewer')
        || api('issues/'+pr.number+'/timeline?per_page=100').some(e=>e.event==='review_requested' && e.requested_reviewer?.login==='Copilot');
    if (!requested()) {
        try { gh('pr','edit',String(pr.number),'--add-reviewer','@copilot'); }
        catch { console.log('Checking GitHub for a recorded review request'); }
        await pause(6000);
        assert(requested(),'Copilot request not recorded. Publication blocked.');
    }
}
if (mode==='prepare') prepare();
else if (mode==='request') await request(snapshot());
