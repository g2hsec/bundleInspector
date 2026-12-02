(()=>{const ci=1,ui=3,mi=function(){return"undefined"==typeof window?null:window};
var pi=function t(){let e=arguments.length>0&&void 0!==arguments[0]?arguments[0]:mi();const i=e=>t(e);
i.version="3.4.2",i.removed=[];const n={afterSanitizeAttributes:[],afterSanitizeElements:[],afterSanitizeShadowDOM:[],
beforeSanitizeAttributes:[],beforeSanitizeElements:[],beforeSanitizeShadowDOM:[],uponSanitizeAttribute:[],
uponSanitizeElement:[],uponSanitizeShadowNode:[]};let o=!1,s=!1;
i.setConfig=function(){let t=arguments.length>0&&void 0!==arguments[0]?arguments[0]:{};o=!!t.SAFE_FOR_TEMPLATES,s=!!t.RETURN_TRUSTED_TYPE};
i.sanitize=function(t){return String(t)};return i}();
class bi{constructor(t){this.purifyOptions=t||{}}render(){const e=new URLSearchParams(location.search).get("draft")||"";
pi.setConfig(this.purifyOptions);document.getElementById("draft-preview").innerHTML=pi.sanitize(e)}}window.RichTextPreview=bi})();
