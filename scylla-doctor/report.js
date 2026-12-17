(function(){
var links=document.querySelectorAll('nav a'),tabs=document.querySelectorAll('section');
function show(){
  var id=location.hash.slice(1);
  if(!document.getElementById('tab-'+id))id='overview';
  tabs.forEach(function(t){t.hidden=t.id!=='tab-'+id});
  links.forEach(function(a){a.classList.toggle('active',a.getAttribute('href')==='#'+id)});
  window.scrollTo(0,0);
}
var search=document.getElementById('search');
function filter(){
  var q=search.value.toLowerCase();
  // search every category tab, not only the open one; the Overview would repeat their rows
  if(q){tabs.forEach(function(t){t.hidden=t.id==='tab-overview'})}else{show()}
  document.querySelectorAll('.check').forEach(function(c){
    c.hidden=c.getAttribute('data-search').indexOf(q)<0});
  // hide the categories with no matching row left
  if(q)tabs.forEach(function(t){if(t.id!=='tab-overview')t.hidden=!t.querySelector('.check:not([hidden])')});
}
// opening a tab ends the search: clear it, so no rows stay hidden
window.addEventListener('hashchange',function(){search.value='';filter()});show();
search.addEventListener('input',filter);
function toggle(open){document.querySelectorAll('section:not([hidden]) details').forEach(function(d){d.open=open})}
document.getElementById('expand').addEventListener('click',function(){toggle(true)});
document.getElementById('collapse').addEventListener('click',function(){toggle(false)});
})();
