"use strict";(self.webpackChunkshop_web=self.webpackChunkshop_web||[]).push([[905],{6170:function(e,t,n){n.d(t,{p:function(){return P}});var a,s,i=n(9342),c=n(6118),p=n(2207),f=n(4011);var S=gql`
  type Query {
    cart: Cart
  }
`,E=p.ZP`extend type Cart { coupon: String }`,F=(0,i.Ps)(a||(a=(0,c.Z)(["\n  fragment CartParts on Cart {\n    id\n  }\n"]))),L=(0,i.Ps)(s||(s=(0,c.Z)(["query the server for { results }"]))),C=(0,f.iv)`{ color: red }`,M=p.ZP`{ viewer { id } }`,H=p.ZP.span`
  font-weight: 600;
`,Q={query:"query PlainObject { cart { id } }"},R="query PlainString { cart { id } }",B=function(s){return{kind:"Document",definitions:[{kind:"OperationDefinition",operation:"query",selectionSet:s}]}},O={kind:"Document",definitions:[{kind:"FragmentDefinition",name:{kind:"Name",value:"CartFields"},typeCondition:{kind:"NamedType",name:{kind:"Name",value:"Cart"}},selectionSet:{kind:"SelectionSet",selections:[{kind:"Field",name:{kind:"Name",value:"id"}}]}}]};function P(){return{schema:S,extension:E,fragment:F,prose:L,style:C,shorthand:M,label:H,plain:Q,text:R,build:B,fragmentDocument:O}}}}]);
