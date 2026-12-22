// T22 operator dashboard profile. The landing-page report remains FAIL 29.
// IDs follow the original D07 findings. Values are observed in Chrome, never
// inferred from the landing-page verdict. Run via tests/browser/pilot.mjs.
export const findings = [
  ['hero-fill', 'Brand, autonomous goals and primary review action visible'],
  ['flush', 'Strategy and activity boxes have a clear gutter'],
  ['flush', 'Channels and report boxes have a clear gutter'],
  ['nav', 'Named navigation, four unique destinations and skip target'],
  ['cta', 'Review or replay action, simulation label and read-only report'],
  ['copy-headings', 'One page heading and four named section destinations'],
  ['contrast', 'Rendered text, expanded details and focused controls at least 4.5:1'],
  ['moment-none', 'Immediate keyboard response and static reduced-motion hover'],
  ['hero-screen', 'Lead fits its track and contains its title and action'],
  ['hero-screen', 'Strategy follows lead without overlap'],
  ['section-height', 'Channels contains its heading and content'],
  ['section-height', 'Report contains its heading and content'],
  ['section-height', 'Strategy contains its heading and content'],
  ['section-height', 'Activity contains its heading and content'],
  ['section-air', 'Strategy/activity separation follows the responsive axis'],
  ['section-air', 'Channels/report separation follows the responsive axis'],
  ['one-section', 'Top and bottom rows separated with details open and closed'],
  ['one-section', 'One main landmark with one lead followed by four panels'],
  ['one-heading', 'Section headings occupy distinct painted boxes'],
  ['container-edges', 'Lead aligns to main and spans its columns'],
  ['container-edges', 'Strategy follows the first grid track'],
  ['container-edges', 'Silver artwork covers the viewport behind glass'],
  ['container-edges', 'Skip link fits with its focus outline and works'],
  ['container-edges', 'Simulation label stays inside the header'],
  ['container-edges', 'Activity aligns with its own track and heading inset'],
  ['row-lines', 'Report text stays within its panel'],
  ['row-lines', 'Activity text stays within its panel'],
  ['row-lines', 'Disclosure text stays within its assigned track'],
  ['container', 'Centered outer edges and no horizontal scroll or clipping']
].map(([original, criterion], index) => ({id:index+1, original, criterion}));

// Serialized into the existing Chrome session. Do not inject a stylesheet or
// change the CSP. Use the same function for normal and deliberately broken DOMs.
export function measureDashboard(panel) {
  const all = selector => [...document.querySelectorAll(selector)];
  const get = selector => document.querySelector(selector);
  const rect = el => el.getBoundingClientRect();
  const box = selector => rect(get(selector));
  const visible = el => el.checkVisibility({opacityProperty:true,visibilityProperty:true}) &&
    rect(el).width > 0 && rect(el).height > 0;
  const near = (a,b) => Math.abs(a-b) < 0.1;
  const contains = (a,b) => b.left >= a.left-0.1 && b.right <= a.right+0.1 &&
    b.top >= a.top-0.1 && b.bottom <= a.bottom+0.1;
  const overlap = (a,b) => Math.min(a.right,b.right)>Math.max(a.left,b.left) &&
    Math.min(a.bottom,b.bottom)>Math.max(a.top,b.top);
  const separate = boxes => boxes.every((a,i) => boxes.slice(i+1).every(b => !overlap(a,b)));
  const inside = (parent,selector) => visible(get(selector)) && contains(box(parent),box(selector));
  const ids = ['strategy','activity','channels','report'];
  const [header,nav,main,lead,a,b,c,d] =
    ['header','nav','main','.lead',...ids.map(id=>'#'+id)].map(box);
  const stacked = innerWidth < 832;
  const pairGap = (x,y) => stacked ? y.top-x.bottom : y.left-x.right;
  const rowGap = stacked ? c.top-b.bottom : c.top-a.bottom;
  const links = all('nav a');
  const label = get('header mark');
  const primary = get('.primary');
  const policy = get('meta[http-equiv="Content-Security-Policy"]').content;
  const textBounds={};
  const textFits = (selector, parent=selector) => {
    const walker = document.createTreeWalker(get(selector),NodeFilter.SHOW_TEXT);
    const lines=textBounds[selector]=[];
    while (walker.nextNode()) {
      const node=walker.currentNode;
      if (!node.textContent.trim() || node.parentElement.closest('select') ||
          !node.parentElement.checkVisibility({contentVisibilityAuto:true,visibilityProperty:true})) continue;
      const range=document.createRange();
      range.selectNodeContents(node);
      for (const r of range.getClientRects()) {
        if (!r.width || !r.height) continue;
        lines.push([r.left,r.top,r.right,r.bottom]);
        if (!contains(box(parent),r)) return false;
      }
    }
    return lines.length>0;
  };
  const fits = id => {
    const section=get('#'+id);
    return inside('#'+id,'#'+id+' h2') && section.scrollHeight<=section.clientHeight &&
      section.scrollWidth<=section.clientWidth && textFits('#'+id);
  };
  const headings=all('main h2');
  const art=get('.motifs');
  const style=getComputedStyle(art);
  const goals=get('header p').innerText;
  const checks = {
    1: get('header strong').innerText.replace(/\s/g,'')==='SMARTon' &&
       /autonomous.*acquire.*advertising.*revenue/i.test(goals) &&
       visible(get('header p')) && visible(primary) && header.bottom<=innerHeight,
    2: !overlap(a,b) && pairGap(a,b)>=16,
    3: !overlap(c,d) && pairGap(c,d)>=16,
    4: get('nav').getAttribute('aria-label')?.trim().length>0 && links.length===4 &&
       links.every((link,i)=>visible(link) && link.hash==='#'+ids[i] &&
         all(link.hash).length===1 && get(link.hash).getAttribute('tabindex')==='-1') &&
       get('.skip').hash==='#overview' && all('#overview').length===1,
    5: label.innerText.includes('Simulation') && !get('form,iframe') &&
       (panel ? primary.matches('#run:enabled') && /replay simulation/i.test(primary.innerText) &&
         get('#export:enabled')!==null && /external actions\s*0/i.test(get('#money').textContent) :
         primary.hash==='#activity' && /reach unknown/i.test(get('#report').innerText)),
    6: all('h1').length===1 && visible(get('h1')) && headings.length===4 &&
       headings.every((h,i)=>h.closest('section').id===ids[i] &&
         h.innerText===(panel ? ['Strategy','Review steps','Channels','Budget report'] :
           ['Strategy','Activity','Channels','Simulated report'])[i]),
    9: inside('.lead','h1') && inside('.lead','.primary') && textFits('.lead'),
    10: near(a.top-lead.bottom,16) && !overlap(lead,a),
    11: fits('channels'), 12: fits('report'), 13: fits('strategy'), 14: fits('activity'),
    15: near(pairGap(a,b),16) && (stacked ? near(a.left,b.left) : near(a.top,b.top)),
    16: near(pairGap(c,d),16) && (stacked ? near(c.left,d.left) : near(c.top,d.top)),
    17: near(rowGap,16) && (stacked || near(d.top-b.bottom,16)) && separate([lead,a,b,c,d]),
    18: all('main').length===1 && all('main > .lead').length===1 &&
        get('main').firstElementChild.matches('.lead') &&
        all('main > section[id]').map(el=>el.id).join()===ids.join(),
    19: headings.length===4 && headings.every(visible) && separate(headings.map(rect)),
    20: near(lead.left,main.left) && near(lead.right,main.right) && near(lead.right,header.right),
    21: near(a.left,lead.left) && near(a.left,c.left) && near(a.right,c.right) &&
        near(box('h1').left,box('#strategy h2').left),
    22: getComputedStyle(document.documentElement).backgroundColor==='rgb(208, 214, 224)' &&
        visible(art) && style.position==='fixed' && style.pointerEvents==='none' &&
        Number(style.opacity)>0 && near(rect(art).width,innerWidth) && near(rect(art).height,innerHeight) &&
        all('.motifs svg').length===5 && all('.motifs svg').every(visible) &&
        all('.glass').every(el=>{
          const s=getComputedStyle(el);
          return s.backdropFilter.includes('blur') && s.boxShadow.includes('inset') &&
            s.backgroundImage.includes('gradient') && parseFloat(s.borderRadius)>0;
        }),
    24: visible(label) && contains(header,rect(label)) && !overlap(rect(label),box('header strong')) &&
        !overlap(rect(label),box('header p')) && textFits('header'),
    25: near(b.left,d.left) && near(b.right,lead.right) &&
        near(box('#activity h2').left-b.left,box('#strategy h2').left-a.left),
    26: textFits('#report') && near(d.right,lead.right),
    27: textFits('#activity') && near(b.right,lead.right),
    28: all('summary').length===(panel?2:1) && all('summary').every(el=>
        visible(el) && contains(rect(el.closest('section,footer')),rect(el)) &&
        el.scrollWidth<=el.clientWidth),
    29: near(header.left,innerWidth-header.right) && near(header.left,nav.left) &&
        near(nav.top-header.bottom,16) && near(stacked ? lead.top-nav.bottom : lead.left-nav.right,16) &&
        document.documentElement.scrollWidth<=document.documentElement.clientWidth &&
        all('a,button,select,summary').every(el=>el.offsetWidth>=44 && el.offsetHeight>=44) &&
        all('.glass').every(el=>rect(el).left>=0 && rect(el).right<=innerWidth &&
          el.scrollWidth<=el.clientWidth && el.scrollHeight<=el.clientHeight)
  };
  const boxes=[lead,a,b,c,d].map(({x,y,width,height})=>[x,y,width,height]);
  return {checks,boxes,policy,stacked,textBounds,expanded:all('details').every(el=>el.open),
    headings:headings.map(h=>h.innerText),label:label.innerText,goals,
    viewport:[innerWidth,innerHeight,devicePixelRatio],scrollWidth:document.documentElement.scrollWidth,
    intersection:[Math.min(a.right,b.right)-Math.max(a.left,b.left),
                  Math.min(a.bottom,b.bottom)-Math.max(a.top,b.top)],
    gaps:[pairGap(a,b),pairGap(c,d),rowGap],collision:overlap(a,b)};
}
