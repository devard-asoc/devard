/**
 * @name Write to an unmodifiable JDK collection
 * @description The collection returned by this JDK factory rejects mutations.
 * @kind problem
 * @problem.severity error
 * @precision high
 * @id java/devard/unmodifiable-collection-write
 * @tags reliability
 */

import java

private predicate unmodifiableFactory(Method factory) {
  factory.hasQualifiedName("java.util", ["List", "Set", "Map"], ["of", "copyOf"]) or
  factory.hasQualifiedName("java.util", "Map", "ofEntries") or
  factory.hasQualifiedName("java.util.stream", "Stream", "toList") or
  factory
      .hasQualifiedName("java.util", "Collections",
        [
          "unmodifiableCollection", "unmodifiableList", "unmodifiableSet", "unmodifiableMap",
          "unmodifiableSortedSet", "unmodifiableSortedMap", "unmodifiableNavigableSet",
          "unmodifiableNavigableMap"
        ])
}

private predicate mutator(Method target) {
  target
      .hasQualifiedName("java.util", ["Collection", "List", "Set", "SortedSet", "NavigableSet"],
        [
          "add", "addAll", "remove", "removeAll", "removeIf", "retainAll", "clear", "set", "sort",
          "replaceAll"
        ]) or
  target
      .hasQualifiedName("java.util", ["Map", "SortedMap", "NavigableMap"],
        [
          "put", "putAll", "putIfAbsent", "remove", "clear", "replace", "replaceAll", "compute",
          "computeIfAbsent", "computeIfPresent", "merge"
        ])
}

from MethodCall write, MethodCall factory
where
  write.getFile().getExtension() = "java" and
  mutator(write.getMethod().getSourceDeclaration()) and
  unmodifiableFactory(factory.getMethod().getSourceDeclaration()) and
  (
    write.getQualifier() = factory
    or
    exists(LocalVariableDecl v |
      write.getQualifier() = v.getAnAccess() and
      v.getInitializer() = factory and
      not v.getAnAccess().isVarWrite()
    )
  )
select write,
  "The result of " + factory.getMethod().getName() +
    "() is unmodifiable. Make a mutable copy before calling " + write.getMethod().getName() + "()."
