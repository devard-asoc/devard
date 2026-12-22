// Inert examples for CodeQL extraction only. No function is called at module load.
function predicateExamples(choose) {
  const values = [1, 2, 3];
  const positive = async n => n > 0;
  const maybe = choose ? positive : n => n > 1;
  values.filter(positive);
  [1, 2].every(async n => n !== 2);
  Array.from(values).findIndex(async n => n === 1);
  values.some(maybe);
  values.filter(n => n > 0);
  values.map(positive);
  const catalog = {filter: callback => callback(1)};
  catalog.filter(positive);
}

function orderExamples() {
  const values = [3, 2, 1];
  const bySize = async (a, b) => a - b;
  values.sort(bySize);
  [2, 1].toSorted(async (a, b) => b - a);
  values.sort((a, b) => a - b);
  const custom = [1, 2];
  custom.sort = callback => callback(1, 2);
  custom.sort(bySize);
}

async function aggregateExamples() {
  const task = async () => 1;
  await Promise.all([task, async () => 1]);
  await Promise.allSettled([async () => 1]);
  await Promise.all([task(), Promise.resolve(1)]);
  await Promise.all([]);
  await Promise.all([1, task]);
}

function customAggregator(Promise) {
  return Promise.all([async () => 1]);
}

function decodedExample(value) {
  const one = atob("MQ==");
  const copy = one;
  eval(copy);
  Number(one);
  eval("1");
  return atob(value);
}

function customDecoder(atob) {
  return eval(atob("MQ=="));
}
