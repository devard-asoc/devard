/// <reference types="vite/client" />
import {expect, it} from 'vitest';
import ts from 'typescript';
import english from '../src/locales/en.json';

const sources = import.meta.glob<string>(
  ['../src/*.ts', '../src/*.tsx', '!../src/*.test.*', '!../src/*.d.ts'],
  {query: '?raw', import: 'default', eager: true},
);

it('has a catalog entry and the correct arguments for each literal msg call', () => {
  const issues: string[] = [];
  for (const [path, source] of Object.entries(sources)) {
    const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest);
    function check(node: ts.Node) {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'msg') {
        const [key, ...args] = node.arguments;
        if (key && ts.isStringLiteralLike(key)) {
          const tokens = new Set(key.text.match(/\{\d+\}/g));
          if (!Object.hasOwn(english, key.text) || tokens.size !== args.length ||
              args.some((_, i) => !tokens.has('{' + i + '}'))) {
            const {line} = file.getLineAndCharacterOfPosition(key.getStart(file));
            issues.push(path + ':' + (line + 1) + ' ' + key.text);
          }
        }
      }
      ts.forEachChild(node, check);
    }
    check(file);
  }
  expect(issues).toEqual([]);
});
