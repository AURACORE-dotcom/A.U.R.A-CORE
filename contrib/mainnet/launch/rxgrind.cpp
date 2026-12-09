// RandomX nonce grinder: stdin lines "<key64hex> <blob160hex> <target64hex big-endian>", prints nonce per line.
#include <randomx.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
static std::vector<uint8_t> unhex(const std::string& s){std::vector<uint8_t> v;for(size_t i=0;i+1<s.size();i+=2)v.push_back(std::stoi(s.substr(i,2),nullptr,16));return v;}
int main(){
  const int T=std::thread::hardware_concurrency();
  randomx_flags fl=randomx_get_flags();
  std::string curkey; randomx_cache* cache=nullptr; randomx_dataset* ds=nullptr; std::vector<randomx_vm*> vms;
  std::string k,b,t;
  while(std::cin>>k>>b>>t){
    if(k!=curkey){
      for(auto v:vms)randomx_destroy_vm(v); vms.clear(); if(ds)randomx_release_dataset(ds); if(cache)randomx_release_cache(cache);
      auto kb=unhex(k); cache=randomx_alloc_cache(fl); randomx_init_cache(cache,kb.data(),kb.size());
      ds=randomx_alloc_dataset(fl|RANDOMX_FLAG_FULL_MEM); unsigned long n=randomx_dataset_item_count();
      std::vector<std::thread> w; for(int i=0;i<T;i++)w.emplace_back([=]{randomx_init_dataset(ds,cache,n*i/T,n*(i+1)/T-n*i/T);}); for(auto&x:w)x.join();
      for(int i=0;i<T;i++)vms.push_back(randomx_create_vm(fl|RANDOMX_FLAG_FULL_MEM,nullptr,ds));
      curkey=k;
    }
    auto blob=unhex(b); auto tgt=unhex(t); // big-endian
    std::atomic<uint64_t> next{0}; std::atomic<int64_t> found{-1};
    std::vector<std::thread> w;
    for(int i=0;i<T;i++)w.emplace_back([&,i]{
      std::vector<uint8_t> bl=blob; uint8_t h[32];
      while(found.load()<0){
        uint64_t nn=next++; if(nn>0xffffffffULL)return;
        uint32_t n32=(uint32_t)nn; memcpy(&bl[39],&n32,4);
        randomx_calculate_hash(vms[i],bl.data(),bl.size(),h);
        // compare little-endian hash with big-endian target
        int cmp=0; for(int j=0;j<32;j++){uint8_t hv=h[31-j],tv=tgt[j]; if(hv!=tv){cmp=hv<tv?-1:1;break;}}
        if(cmp<=0){int64_t e=-1; found.compare_exchange_strong(e,(int64_t)nn);
          // keep smallest: not needed
          return;}
      }});
    for(auto&x:w)x.join();
    std::cout<<found.load()<<std::endl;
  }
}
