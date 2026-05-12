#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/inet.h>
#define IP_OFFSET 0x1FFF
#define IP_MF 0x2000

static struct nf_hook_ops telnetFilterHook;

//Hook function to modify packets
unsigned int telnetFilter(void *priv, struct sk_buff *skb,
                 const struct nf_hook_state *state)
{
	//IP header pointer
  struct iphdr *iph;
  //locate IP header
  iph = ip_hdr(skb);
  //identify non-initial fragments
  if (iph->protocol == IPPROTO_UDP && iph->frag_off & htons(IP_OFFSET) && iph->frag_off & htons(IP_MF)) {
    //reset MF and frgment offset 
    iph->frag_off = 0;
    //reset and calculate IP checksum
    iph->check = 0;
    iph->check = ip_fast_csum((unsigned char*)iph,iph->ihl);
  } 
  return NF_ACCEPT;
}


int setUpFilter(void) {
        printk(KERN_INFO "Registering a Telnet filter.\n");
        telnetFilterHook.hook = telnetFilter; 
        telnetFilterHook.hooknum = NF_INET_POST_ROUTING;
        telnetFilterHook.pf = PF_INET;
        telnetFilterHook.priority = NF_IP_PRI_FIRST;
        // Register the hook.
        nf_register_net_hook(&init_net,&telnetFilterHook);
        return 0;
}

void removeFilter(void) {
        printk(KERN_INFO "Telnet filter is being removed.\n");
        nf_unregister_net_hook(&init_net,&telnetFilterHook);
}

module_init(setUpFilter);
module_exit(removeFilter);

MODULE_LICENSE("GPL");
