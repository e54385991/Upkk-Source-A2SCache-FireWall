export function downloadJson(filename, value) {
  const blob = new Blob([`${JSON.stringify(value, null, 2)}\n`], {type: "application/json"});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export async function readJsonFile(file) {
  if (!file) throw new Error("未选择导入文件");
  if (file.size > 1024 * 1024) throw new Error("导入文件不能超过 1 MiB");
  const text = await file.text();
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`JSON 格式错误：${error.message}`);
  }
}

export function importedModule(documentValue, moduleName) {
  if (!documentValue || typeof documentValue !== "object" || Array.isArray(documentValue))
    throw new Error("导入文件根节点必须是对象");
  const value = documentValue[moduleName] ?? documentValue;
  if (!value || typeof value !== "object" || Array.isArray(value) || !Array.isArray(value.rules))
    throw new Error(`导入文件必须包含 ${moduleName}.rules 数组`);
  return {enabled: Boolean(value.enabled), rules: value.rules};
}
