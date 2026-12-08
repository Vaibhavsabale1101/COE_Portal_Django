'use strict';
document.querySelectorAll('form[data-confirm]').forEach(form=>form.addEventListener('submit',event=>{if(!window.confirm(form.dataset.confirm))event.preventDefault();}));
document.querySelectorAll('[data-print]').forEach(button=>button.addEventListener('click',()=>window.print()));
const course=document.querySelector('#course-choice');
course?.addEventListener('change',()=>{const field=course.form.querySelector('[name="fee"]');if(field){field.value=course.selectedOptions[0]?.dataset.fee||'';}});

document.querySelector('[data-password-toggle]')?.addEventListener('click',function(){const show=this.getAttribute('aria-pressed')!=='true';this.form.querySelectorAll('input[autocomplete]').forEach(x=>x.type=show?'text':'password');this.setAttribute('aria-pressed',String(show));this.textContent=show?'Hide passwords':'Show passwords';});
if(['courses.php','batches.php','catalog.php'].includes(location.pathname.split('/').pop())){
 document.querySelectorAll('.tablewrap').forEach((wrap,i)=>{const label=document.createElement('label');label.textContent='Quick search this table';const input=document.createElement('input');input.type='search';input.placeholder='Type a course, batch, status or fee…';label.append(input);const count=document.createElement('p');count.className='muted';count.setAttribute('aria-live','polite');wrap.before(label,count);const rows=[...wrap.querySelectorAll('tbody tr')];const update=()=>{let n=0;rows.forEach(row=>{row.hidden=!row.textContent.toLowerCase().includes(input.value.trim().toLowerCase());if(!row.hidden)n++;});count.textContent=n+' of '+rows.length+' records shown';};input.addEventListener('input',update);update();});
}
document.querySelectorAll('form').forEach(form=>form.addEventListener('submit',event=>{if(event.defaultPrevented)return;const button=event.submitter;if(button&&form.method.toLowerCase()==='post'){setTimeout(()=>{button.disabled=true;button.textContent='Please wait…';},0);}}));
