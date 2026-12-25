import {shots,done} from './shot.mjs';
const S='/tmp/claude-0/s/972188543131/scratchpad/console-design-2/b/', P=S+'site/pics';
await shots(['harbour','cobalt','spruce','mulberry','kiln','graphite','contrast','org'].flatMap(p=>['light','dark'].map(t=>[`${p}-${t}`,'security',p,t,1440,900,false])),P,1);
await shots([['phone-0','management','harbour','light',390,844],['phone-1','work','spruce','light',390,844],['phone-2','finding','mulberry','dark',390,844],['phone-3','cve','cobalt','light',390,844],['phone-4','log','graphite','dark',390,844]],P,2);
await shots([
 ['01-start-management-harbour-light','management','harbour','light',1440,900,true],
 ['02-start-security-harbour-dark','security','harbour','dark',1440,900,true],
 ['03-start-my-work-spruce-light','work','spruce','light',1440,900,true],
 ['04-wall-screen-harbour-dark','wall','harbour','dark',1920,1080,false],
 ['05-findings-by-owner-cobalt-light','findings','cobalt','light',1440,900,true],
 ['06-findings-drawer-harbour-dark','findings-open','harbour','dark',1440,900,false],
 ['07-finding-used-in-attacks-harbour-light','finding','harbour','light',1440,900,true],
 ['08-one-cve-all-machines-mulberry-light','cve','mulberry','light',1440,900,true],
 ['09-machine-kiln-light','machine','kiln','light',1440,900,true],
 ['10-log-and-why-not-graphite-dark','log','graphite','dark',1440,900,true],
 ['11-activity-cobalt-dark','activity','cobalt','dark',1440,900,true],
 ['12-work-board-harbour-light','board','harbour','light',1440,900,true],
 ['13-appearance-cobalt-light','appearance','cobalt','light',1440,900,true],
 ['14-management-report-page-1','report','harbour','light',860,1180,true],
 ['15-all-themes-side-by-side','themes','graphite','light',1600,1000,true],
 ['16-phones','phones','harbour','light',2182,932,true]],S+'shots',2);
done();
