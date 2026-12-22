function typedExamples(values: number[]) {
  return values.some(async (n: number): Promise<boolean> => n > 0);
}

function typedOrder(values: number[]) {
  return values.sort(async (a: number, b: number): Promise<number> => a - b);
}

function syncOrder(values: number[]) {
  return values.sort((a, b) => a - b);
}
