// ToriHanzoExport.java — Ghidra headless post-script for Tori-Hanzo.
//
// Writes one JSON file describing the analyzed binary so the security agent
// can reason about it without opening the Ghidra GUI:
//   program, format, language, image base, memory sections,
//   functions, external imports, defined strings, and the decompiled
// pseudo-C of the functions that call risky APIs.
//
// Usage (Tori-Hanzo launches this automatically; args are positional):
//   analyzeHeadless <proj> th -import <bin> -scriptPath ghidra_scripts \
//     -postScript ToriHanzoExport.java <out.json> [maxFunctions] [maxImports] \
//     [maxStrings] [maxDecompiled] -deleteProject
//
// Only Ghidra's own API is used — no third-party JSON library.  Requires
// Ghidra 10.x+ (JDK 17 for current releases).

//@category Tori-Hanzo
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;

public class ToriHanzoExport extends GhidraScript {

    // Import-name fragments whose callers are worth decompiling.
    private static final String[] RISKY = {
        "socket", "connect", "bind", "listen", "accept", "send", "recv",
        "getaddrinfo", "exec", "system", "popen", "fork", "spawn",
        "dlopen", "dlsym", "loadlibrary", "getprocaddress", "ptrace",
        "process_vm", "writeprocessmemory", "virtualalloc", "crypt",
        "rsa", "aes", "regset", "regopen", "createservice", "openscmanager",
        "internetopen", "urldownload", "winhttp", "wininet", "shell",
        "mmap", "mprotect"
    };

    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.toString();
    }

    private static boolean printable(String s) {
        int bad = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') bad++;
        }
        return bad * 10 < s.length(); // <10% control characters
    }

    private static boolean risky(String name) {
        String n = name.toLowerCase();
        for (String r : RISKY) {
            if (n.contains(r)) return true;
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("ToriHanzoExport: usage <out.json> [maxFunctions] " +
                    "[maxImports] [maxStrings] [maxDecompiled]");
            return;
        }
        Path out = Path.of(args[0]);
        int maxFunctions = arg(args, 1, 400);
        int maxImports = arg(args, 2, 300);
        int maxStrings = arg(args, 3, 500);
        int maxDecompiled = arg(args, 4, 3);

        StringBuilder j = new StringBuilder(64 * 1024);
        j.append("{\n");
        j.append("  \"program\": \"").append(esc(currentProgram.getName())).append("\",\n");
        j.append("  \"format\": \"")
            .append(esc(currentProgram.getExecutableFormat() == null
                ? "unknown" : currentProgram.getExecutableFormat()))
            .append("\",\n");
        j.append("  \"language\": \"")
            .append(esc(currentProgram.getLanguageID().getIdAsString()))
            .append("\",\n");
        j.append("  \"compiler\": \"")
            .append(esc(currentProgram.getCompilerSpec().getCompilerSpecID()))
            .append("\",\n");
        j.append("  \"image_base\": \"")
            .append(esc(currentProgram.getImageBase().toString())).append("\",\n");

        // ---- memory sections ----
        j.append("  \"sections\": [\n");
        boolean first = true;
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!first) j.append(",\n");
            first = false;
            j.append("    {\"name\": \"").append(esc(b.getName()))
                .append("\", \"size\": ").append(b.getSize())
                .append(", \"execute\": ").append(b.isExecute())
                .append(", \"write\": ").append(b.isWrite())
                .append(", \"initialized\": ").append(b.isInitialized())
                .append("}");
        }
        j.append("\n  ],\n");

        // ---- functions ----
        int fnCount = 0;
        j.append("  \"functions\": [\n");
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        while (fit.hasNext() && fnCount < maxFunctions) {
            Function f = fit.next();
            if (f.isExternal()) continue;
            if (fnCount > 0) j.append(",\n");
            j.append("    {\"name\": \"").append(esc(f.getName()))
                .append("\", \"entry\": \"").append(esc(f.getEntryPoint().toString()))
                .append("\", \"size\": ").append(f.getBody().getNumAddresses())
                .append(", \"thunk\": ").append(f.isThunk())
                .append(", \"signature\": \"")
                .append(esc(trim(f.getSignature().getPrototypeString(), 200)))
                .append("\"}");
            fnCount++;
        }
        j.append("\n  ],\n");
        j.append("  \"function_count\": ").append(fnCount).append(",\n");

        // ---- external imports (deduplicated names) ----
        Set<String> imports = new LinkedHashSet<>();
        SymbolIterator sit = currentProgram.getSymbolTable().getExternalSymbols();
        while (sit.hasNext() && imports.size() < maxImports) {
            Symbol s = sit.next();
            String name = s.getName();
            if (name != null && !name.isEmpty()) imports.add(name);
        }
        j.append("  \"imports\": [\n");
        boolean fi = true;
        for (String name : imports) {
            if (!fi) j.append(",\n");
            fi = false;
            j.append("    \"").append(esc(name)).append("\"");
        }
        j.append("\n  ],\n");

        // ---- defined strings ----
        int strCount = 0;
        j.append("  \"strings\": [\n");
        DataIterator dit = currentProgram.getListing().getDefinedData(true);
        while (dit.hasNext() && strCount < maxStrings) {
            Data d = dit.next();
            Object v = d.getValue();
            if (!(v instanceof String)) continue;
            String s = (String) v;
            if (s.length() < 4 || s.length() > 300 || !printable(s)) continue;
            if (strCount > 0) j.append(",\n");
            j.append("    {\"value\": \"").append(esc(s)).append("\", \"address\": \"")
                .append(esc(d.getAddress().toString())).append("\"}");
            strCount++;
        }
        j.append("\n  ],\n");
        j.append("  \"string_count\": ").append(strCount).append(",\n");

        // ---- decompile the callers of risky imports ----
        Set<Function> targets = new LinkedHashSet<>();
        SymbolIterator ext = currentProgram.getSymbolTable().getExternalSymbols();
        while (ext.hasNext() && targets.size() < maxDecompiled) {
            Symbol s = ext.next();
            if (!risky(s.getName())) continue;
            Address at = s.getAddress();
            if (at == null) continue;
            ReferenceIterator rit = currentProgram.getReferenceManager().getReferencesTo(at);
            while (rit.hasNext() && targets.size() < maxDecompiled) {
                Reference r = rit.next();
                Function fn = getFunctionContaining(r.getFromAddress());
                if (fn != null && !fn.isExternal()) targets.add(fn);
            }
        }

        j.append("  \"decompiled\": [\n");
        DecompInterface decomp = new DecompInterface();
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(true);
        decomp.openProgram(currentProgram);
        boolean fd = true;
        for (Function fn : targets) {
            DecompileResults res = decomp.decompileFunction(fn, 60, monitor);
            if (!res.decompileCompleted() || res.getDecompiledFunction() == null) continue;
            String code = res.getDecompiledFunction().getC();
            if (code == null) continue;
            if (!fd) j.append(",\n");
            fd = false;
            j.append("    {\"name\": \"").append(esc(fn.getName()))
                .append("\", \"entry\": \"").append(esc(fn.getEntryPoint().toString()))
                .append("\", \"code\": \"").append(esc(trim(code, 4000))).append("\"}");
        }
        j.append("\n  ]\n");
        decomp.dispose();

        j.append("}\n");
        Files.writeString(out, j.toString(), StandardCharsets.UTF_8);
        println("ToriHanzoExport: wrote " + out + " (" + fnCount + " functions, "
                + imports.size() + " imports, " + strCount + " strings, "
                + targets.size() + " decompiled)");
    }

    private static int arg(String[] a, int i, int dflt) {
        if (i >= a.length) return dflt;
        try {
            return Integer.parseInt(a[i].trim());
        } catch (NumberFormatException e) {
            return dflt;
        }
    }

    private static String trim(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) : s;
    }
}
