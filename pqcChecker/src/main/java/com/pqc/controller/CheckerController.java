package com.pqc.controller;

import java.io.IOException;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

import com.pqc.checker.Model.CheckResult;
import com.pqc.service.CheckerService;
import com.pqc.service.ScanService;

@Controller
public class CheckerController {

    private final CheckerService checker;
    private final ScanService scans;

    public CheckerController(CheckerService checker, ScanService scans) {
        this.checker = checker;
        this.scans = scans;
    }

    @GetMapping("/")
    public String index(Model model) {
        return page(model, null, "");
    }

    @PostMapping("/check")
    public String check(@RequestParam String host, Model model) {
        CheckResult r = checker.check(host);
        return page(model, r, host);
    }

    @PostMapping("/scan")
    public String scan(Model model) throws IOException, InterruptedException {
        scans.scan();
        return page(model, null, "");
    }

    @GetMapping("/api/check")
    @ResponseBody
    public CheckResult api(@RequestParam String host) {
        return checker.check(host);
    }

    private String page(Model model, CheckResult single, String host) {
        model.addAttribute("single", single);
        model.addAttribute("host", host);
        model.addAttribute("report", scans.last());
        model.addAttribute("jdk", Runtime.version().toString());
        return "index";
    }
}
