import React, {createContext,useContext,useEffect,useState} from 'react';
const AuthContext=createContext(null);
const API=import.meta.env.VITE_API_URL || 'http://localhost:5000/api';
export const useAuth=()=>useContext(AuthContext);
export function AuthProvider({children}){
 const [user,setUser]=useState(()=>JSON.parse(localStorage.getItem('cq_user')||'null'));
 const [access,setAccess]=useState(()=>localStorage.getItem('cq_access')||'');
 const [refresh,setRefresh]=useState(()=>localStorage.getItem('cq_refresh')||'');
 const save=data=>{setUser(data.user);setAccess(data.accessToken);setRefresh(data.refreshToken);localStorage.setItem('cq_user',JSON.stringify(data.user));localStorage.setItem('cq_access',data.accessToken);localStorage.setItem('cq_refresh',data.refreshToken);};
 const logout=()=>{setUser(null);setAccess('');setRefresh('');['cq_user','cq_access','cq_refresh'].forEach(k=>localStorage.removeItem(k));};
 async function request(path,options={}){
   const headers={'Content-Type':'application/json',...(options.headers||{})};
   if(access)headers.Authorization=`Bearer ${access}`;
   let response=await fetch(`${API}${path}`,{...options,headers});
   if(response.status===401 && refresh && !path.includes('/auth/')){
     const r=await fetch(`${API}/auth/refresh`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({refreshToken:refresh})});
     if(r.ok){const data=await r.json();save(data);headers.Authorization=`Bearer ${data.accessToken}`;response=await fetch(`${API}${path}`,{...options,headers});}
     else logout();
   }
   const data=await response.json().catch(()=>({message:'Unexpected server response'}));
   if(!response.ok)throw new Error(data.message||'Request failed');
   return data;
 }
 useEffect(()=>{if(access&&!user){request('/auth/me').then(d=>setUser(d.user)).catch(logout);}},[]);
 return <AuthContext.Provider value={{user,access,refresh,save,logout,request}}>{children}</AuthContext.Provider>;
}
