import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

// Extraction fixture only. None of these methods are executed.
class Fixture {
    String impossibleIndex(String text) {
        return text.split(":", 1)[1];
    }

    String impossiblePatternIndex(String text) {
        String[] parts = Pattern.compile(",").split(text, 2);
        return parts[2];
    }

    String validIndices() {
        String[] parts = "a:b:c".split(":", 1);
        parts = new String[]{"a", "b"};
        return parts[1] + "a:b".split(":", 2)[1] + "a:b".split(":", -1)[1]
                + "a:b".split(":", 0)[1];
    }

    void writes(List<String> values) {
        List<String> frozen = List.copyOf(values);
        frozen.add("x");
        Map.of("key", "x").put("key", "y");
        Set.of("a").remove("a");
        values.stream().toList().clear();
    }

    void mutable(List<String> values) {
        List<String> copy = List.copyOf(values);
        copy = new ArrayList<>(copy);
        copy.add("x");
        new ArrayList<>(List.of("a")).clear();
        values.remove("x");
    }

    boolean impossible(Stream<String> items) {
        return items.filter(Objects::nonNull).anyMatch(Objects::isNull);
    }

    boolean guaranteed(Stream<String> items) {
        return items.filter(Objects::isNull).noneMatch(Objects::nonNull);
    }

    boolean possible(Stream<String> items) {
        return items.filter(Objects::nonNull).anyMatch(Objects::nonNull);
    }

    boolean mightBeEmpty(Stream<String> items) {
        return items.filter(Objects::nonNull).allMatch(Objects::isNull);
    }

    boolean transformed(Stream<String> items) {
        return items.filter(Objects::nonNull).map(x -> (String) null).anyMatch(Objects::isNull);
    }

    // "AA==" represents one zero byte. It cannot define a valid class.
    void embedded(java.lang.invoke.MethodHandles.Lookup lookup) throws IllegalAccessException {
        lookup.defineClass(java.util.Base64.getDecoder().decode("AA=="));
        byte[] decoded = java.util.Base64.getUrlDecoder().decode("AA==");
        byte[] alias = decoded;
        lookup.defineHiddenClass(alias, false);
    }

    void dataOnly(java.lang.invoke.MethodHandles.Lookup lookup) throws IllegalAccessException {
        byte[] data = java.util.Base64.getDecoder().decode("AA==");
        lookup.defineHiddenClassWithClassData(new byte[] {0}, data, false);
        data = new byte[] {0};
        lookup.defineClass(data);
    }
}
