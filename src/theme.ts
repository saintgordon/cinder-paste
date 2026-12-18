import type { ThemeRegistration } from 'shiki/core';

/** Cinder's own syntax theme, tuned for the graphite code surface (all tokens >= 4.5:1). */
export const cinderTheme: ThemeRegistration = {
  name: 'cinder',
  type: 'dark',
  colors: { 'editor.background': '#121316', 'editor.foreground': '#dfe2e7' },
  fg: '#dfe2e7',
  bg: '#121316',
  settings: [
    { settings: { foreground: '#dfe2e7', background: '#121316' } },
    { scope: ['comment', 'punctuation.definition.comment', 'string.comment'], settings: { foreground: '#7f8792', fontStyle: 'italic' } },
    { scope: ['keyword', 'storage', 'storage.type', 'storage.modifier', 'keyword.control', 'keyword.operator.new', 'keyword.operator.expression'], settings: { foreground: '#c4a8ff' } },
    { scope: ['keyword.operator', 'punctuation', 'meta.brace', 'punctuation.separator', 'punctuation.terminator'], settings: { foreground: '#a5abb4' } },
    { scope: ['string', 'string.quoted', 'string.template', 'punctuation.definition.string', 'markup.inline.raw'], settings: { foreground: '#a3d49b' } },
    { scope: ['string.regexp', 'constant.character.escape'], settings: { foreground: '#7fd6cb' } },
    { scope: ['constant.numeric', 'constant.language', 'constant.other', 'support.constant', 'variable.other.constant'], settings: { foreground: '#f2b880' } },
    { scope: ['entity.name.function', 'support.function', 'meta.function-call', 'variable.function'], settings: { foreground: '#8db8ff' } },
    { scope: ['entity.name.type', 'entity.name.class', 'support.type', 'support.class', 'entity.other.inherited-class', 'storage.type.primitive'], settings: { foreground: '#74d0e6' } },
    { scope: ['variable.parameter', 'meta.parameter'], settings: { foreground: '#ead7a4' } },
    { scope: ['variable', 'variable.other', 'meta.definition.variable'], settings: { foreground: '#dfe2e7' } },
    { scope: ['entity.name.tag', 'meta.tag.sgml', 'punctuation.definition.tag'], settings: { foreground: '#ff9b9b' } },
    { scope: ['entity.other.attribute-name', 'support.type.property-name', 'meta.object-literal.key'], settings: { foreground: '#f2b880' } },
    { scope: ['markup.heading', 'entity.name.section'], settings: { foreground: '#8db8ff', fontStyle: 'bold' } },
    { scope: ['markup.bold'], settings: { fontStyle: 'bold' } },
    { scope: ['markup.italic'], settings: { fontStyle: 'italic' } },
    { scope: ['markup.underline.link', 'string.other.link'], settings: { foreground: '#8db8ff' } },
    { scope: ['markup.inserted', 'meta.diff.header.to-file', 'punctuation.definition.inserted'], settings: { foreground: '#a3d49b' } },
    { scope: ['markup.deleted', 'meta.diff.header.from-file', 'punctuation.definition.deleted'], settings: { foreground: '#ff9b9b' } },
    { scope: ['markup.changed'], settings: { foreground: '#f2b880' } },
    { scope: ['invalid'], settings: { foreground: '#ff9b9b' } },
  ],
};
