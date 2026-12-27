import {proxy} from './_proxy.js';
export const onRequest=({request})=>proxy(request,'models');
