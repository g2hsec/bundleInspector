import{createElementVNode as _createElementVNode,openBlock as _openBlock,createElementBlock as _createElementBlock,h as _h}from"./assets/runtime-dom-3f1b2c.js";
function renderComment(_ctx,_cache){return _openBlock(),_createElementBlock("div",{class:"comment-body",innerHTML:_ctx.comment.html},null,8,["innerHTML"])}
function renderPreview(_ctx,_cache){return _createElementVNode("section",{class:"preview",innerHTML:_ctx.previewHtml},null,8,["innerHTML"])}
const NoteView={props:["body"],render(){return _h("div",{class:"note",innerHTML:this.body})}};
var LegacyNote={render:function(){var _vm=this,_c=_vm._self._c;return _c("div",{staticClass:"legacy-note",domProps:{innerHTML:_vm._s(_vm.note)}})}};
export{renderComment as a,renderPreview as b,NoteView as c,LegacyNote as d};
