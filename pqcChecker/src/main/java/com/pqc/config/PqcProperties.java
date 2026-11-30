package com.pqc.config;

import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;



@Component
@ConfigurationProperties("pqc")
public class PqcProperties {
	
    private boolean allowPrivateHosts = false;

    private String hybridGroup = "X25519MLKEM768";

    private List<String> classicalGroups =
            new ArrayList<>(List.of("x25519", "secp256r1"));

    private int connectTimeoutMs = 4000;

    private int readTimeoutMs = 4000;


    //a host that is expected to support hybrid key exchange;
    private String controlHost = "cloudflare.com";

    public PqcProperties() {
    }
    
    

    public PqcProperties(boolean allowPrivateHosts, String hybridGroup, List<String> classicalGroups,
			int connectTimeoutMs, int readTimeoutMs, String controlHost) {
		super();
		this.allowPrivateHosts = allowPrivateHosts;
		this.hybridGroup = hybridGroup;
		this.classicalGroups = classicalGroups;
		this.connectTimeoutMs = connectTimeoutMs;
		this.readTimeoutMs = readTimeoutMs;
		this.controlHost = controlHost;
	}



	public boolean isAllowPrivateHosts() {
        return allowPrivateHosts;
    }

    public void setAllowPrivateHosts(boolean allowPrivateHosts) {
        this.allowPrivateHosts = allowPrivateHosts;
    }

    public String getHybridGroup() {
        return hybridGroup;
    }

    public void setHybridGroup(String hybridGroup) {
        this.hybridGroup = hybridGroup;
    }

    public List<String> getClassicalGroups() {
        return classicalGroups;
    }

    public void setClassicalGroups(List<String> classicalGroups) {
        this.classicalGroups = classicalGroups;
    }

    public int getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public void setConnectTimeoutMs(int connectTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
    }

    public int getReadTimeoutMs() {
        return readTimeoutMs;
    }

    public void setReadTimeoutMs(int readTimeoutMs) {
        this.readTimeoutMs = readTimeoutMs;
    }

    public String getControlHost() {
        return controlHost;
    }

    public void setControlHost(String controlHost) {
        this.controlHost = controlHost;
    }
}