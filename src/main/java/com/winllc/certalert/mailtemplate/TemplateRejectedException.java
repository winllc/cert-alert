package com.winllc.certalert.mailtemplate;

import java.util.List;

/**
 * A draft the sandbox will not take, and every reason why: answered as a 400 whose problem
 * detail lists them, so the editor can show each one under the text it is about.
 */
public class TemplateRejectedException extends RuntimeException {

    private final List<String> problems;

    public TemplateRejectedException(List<String> problems) {
        super(problems.isEmpty() ? "The template was refused" : problems.getFirst());
        this.problems = List.copyOf(problems);
    }

    public List<String> problems() {
        return problems;
    }
}
